"""Opt-in default-credential verification for a minimal, fixed protocol set.

The tool runs only when the task carries ``credentialAudit=true``; without that flag
the executor refuses and the model is never offered the tool. Scope is deliberately
tiny: FTP, Redis and HTTP Basic, a fixed built-in dictionary, one attempt per pair,
a global rate limit, and a hard stop after the first success or when the service
starts refusing connections. Passwords are never stored, logged or echoed back.
"""
import base64
import socket
import time
from urllib.parse import urlsplit

from .services import http_connection

MAX_ATTEMPTS = 8
INTER_ATTEMPT_SECONDS = 1.0
DEADLINE_SECONDS = 20.0
CONSECUTIVE_REFUSALS_STOP = 3
PAIRS = (('admin', 'admin'), ('admin', '123456'), ('admin', 'password'), ('admin', ''),
         ('root', 'root'), ('root', '123456'), ('root', 'password'), ('test', 'test'))
SUPPORTED_PORTS = {21: 'ftp', 6379: 'redis', 6380: 'redis'}


class _Stop(Exception):
    """Raised when the service starts refusing; never a reason to keep going."""


def _recv(sock):
    data = sock.recv(512)
    if not data:
        raise _Stop('连接被对端关闭')
    return data.decode('utf-8', 'replace')


def _ftp_pair(sock, user, password):
    sock.recv(256)
    sock.sendall(f'USER {user}\r\n'.encode())
    reply = _recv(sock)
    if not reply.startswith(('331', '230')):
        return None if reply.startswith(('421', '425')) else False
    if reply.startswith('230'):
        return True
    sock.sendall(f'PASS {password}\r\n'.encode())
    reply = _recv(sock)
    if reply.startswith('230'):
        return True
    if reply.startswith(('421', '425')):
        raise _Stop('FTP 开始拒绝连接，立即停止避免触发账户锁定')
    return False


def _redis_pair(sock, user, password):
    command = f'AUTH {user} {password}\r\n' if user else f'AUTH {password}\r\n'
    sock.sendall(command.encode())
    reply = _recv(sock)
    if reply.startswith('+OK'):
        return True
    if reply.startswith(('-DENIED', '-NOAUTH')):
        raise _Stop('Redis 拒绝认证来源，立即停止')
    return False


def _http_pair(sock_unused, target, port, user, password, timeout, encrypted, hostname):
    conn = http_connection(target, port, max(1.0, min(float(timeout), 3.0)), encrypted, hostname, verify=False)
    try:
        header = base64.b64encode(f'{user}:{password}'.encode()).decode('ascii')
        conn.request('GET', '/', headers={'Authorization': 'Basic ' + header,
                                          'User-Agent': 'TraceGrid-CredentialAudit/1', 'Connection': 'close'})
        response = conn.getresponse()
        response.read(128)
        if response.status == 200:
            return True
        if response.status in (401, 403, 404):
            return False
        return None
    finally:
        conn.close()


def _attempt(service, target, port, user, password, timeout, encrypted, hostname):
    if service == 'ftp':
        with socket.create_connection((target, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            return _ftp_pair(sock, user, password)
    if service == 'redis':
        with socket.create_connection((target, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            return _redis_pair(sock, user, password)
    if service == 'http-basic':
        return _http_pair(None, target, port, user, password, timeout, encrypted, hostname)
    return None


def credential_audit(target, port, timeout=1.0, service='', encrypted=False, hostname=None):
    service = service.lower()
    inferred = SUPPORTED_PORTS.get(port)
    if service and service in ('ftp', 'redis'):
        inferred = service
    elif port in (80, 443, 8080, 8443, 8000, 8008, 8888, 9090) or service in ('http', 'https'):
        inferred = 'http-basic'
    if not inferred:
        return {'available': True, 'status': 'completed', 'target': target, 'port': port,
                'authorized': True, 'attempts': 0, 'matches': [], 'checks': [],
                'reason': '该端口协议暂不在默认口令验证范围内（当前支持 FTP/Redis/HTTP Basic）；未执行任何登录尝试。'}
    matches, checks = [], []
    attempts = 0
    refusals = 0
    deadline = time.monotonic() + DEADLINE_SECONDS
    stopped = ''
    for user, password in PAIRS:
        if attempts >= MAX_ATTEMPTS or time.monotonic() >= deadline:
            stopped = '达到内置尝试上限或时间上限'
            break
        if attempts:
            time.sleep(INTER_ATTEMPT_SECONDS)
        attempts += 1
        outcome = None
        try:
            outcome = _attempt(inferred, target, port, user, password, timeout, encrypted, hostname)
        except _Stop as stop:
            stopped = str(stop)
            break
        except (OSError, ValueError, TimeoutError):
            refusals += 1
            if refusals >= CONSECUTIVE_REFUSALS_STOP:
                stopped = '服务连续拒绝或无响应，立即停止避免触发账户锁定'
                break
            checks.append({'id': f'{inferred}-{user}-error', 'title': f'{inferred} 认证探测异常',
                           'status': 'unknown', 'detail': '连接或认证交互失败；不计为口令错误。'})
            continue
        checks.append({'id': f'{inferred}-{user}', 'title': f'{inferred} 默认凭据 {user}',
                       'status': 'review' if outcome else 'pass' if outcome is False else 'unknown',
                       'detail': '该用户名使用内置默认口令可登录；密码未保存。' if outcome else
                                 '该内置默认口令组合未通过认证。' if outcome is False else '服务返回了无法判定的响应。'})
        if outcome is True:
            matches.append({'service': inferred, 'username': user, 'severity': 'high',
                            'detail': f'{inferred.upper()} 服务接受内置默认口令组合（用户名 {user}）；密码未保存，未执行任何读写操作。'})
            stopped = '命中默认凭据，已停止后续尝试'
            break
    return {'available': True, 'status': 'completed', 'target': target, 'port': port,
            'encrypted': encrypted, **({'serverName': hostname} if hostname else {}),
            'authorized': True, 'attempts': attempts, 'matches': matches, 'checks': checks,
            **({'stoppedReason': stopped} if stopped else {}),
            'reason': f'默认口令验证尝试 {attempts} 组（内置字典上限 {MAX_ATTEMPTS}），命中 {len(matches)} 项；'
                      '密码不保存、不外发；未命中不代表口令安全。' + (f' {stopped}' if stopped else '')}
