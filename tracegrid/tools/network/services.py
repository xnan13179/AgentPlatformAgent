"""Read-only service probes; optional domain identity always connects to the pinned scope IP."""
import http.client
import socket
import ssl
import time


def http_connection(target, port, timeout, encrypted=False, hostname=None, verify=True):
    host = hostname or target
    connection = (http.client.HTTPSConnection(host, port, timeout=max(timeout, 1), context=ssl.create_default_context() if verify else ssl._create_unverified_context())
                  if encrypted else http.client.HTTPConnection(host, port, timeout=max(timeout, 1)))
    if hostname:
        # HTTP Host and TLS SNI use the domain, while no tool may resolve it to a different address.
        connection._create_connection = lambda _address, wait, source=None: socket.create_connection((target, port), timeout=wait, source_address=source)
    return connection


def http_headers(target, port, timeout, encrypted=False, hostname=None):
    connection = http_connection(target, port, timeout, encrypted, hostname)
    try:
        connection.request('HEAD', '/', headers={'User-Agent': 'TraceGrid-Assessment/0.2', 'Connection': 'close'})
        response = connection.getresponse()
        if response.status < 100 or response.status > 599:
            raise ValueError('Invalid HTTP status')
        # Do not persist Set-Cookie, session identifiers or response bodies.
        allowed = {'server', 'content-type', 'strict-transport-security', 'x-content-type-options', 'content-security-policy', 'x-frame-options'}
        headers = {k.lower(): v[:300] for k, v in response.getheaders() if k.lower() in allowed}
        return {'available': True, 'status': 'completed', 'target': target, 'port': port,
                'httpStatus': response.status, 'headers': headers, 'encrypted': encrypted,
                **({'serverName': hostname} if hostname else {})}
    except (OSError, ValueError, http.client.HTTPException):
        return {'available': False, 'status': 'unknown', 'target': target, 'port': port, 'reason': 'HTTP HEAD 未取得有效响应'}
    finally:
        connection.close()


def tls_certificate(target, port, timeout, hostname=None):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((target, port), timeout=max(timeout, 1)) as sock:
            with context.wrap_socket(sock, server_hostname=hostname or target) as secure:
                cert = secure.getpeercert()
                expiry = cert.get('notAfter')
                return {'available': True, 'status': 'completed', 'target': target, 'port': port,
                    'protocol': secure.version(), 'cipher': secure.cipher()[0], 'verifiedForIp': True,
                    **({'serverName': hostname} if hostname else {}),
                    'expiresAt': expiry, 'daysRemaining': int((ssl.cert_time_to_seconds(expiry) - time.time()) / 86400) if expiry else None}
    except ssl.SSLCertVerificationError as error:
        return {'available': True, 'status': 'completed', 'target': target, 'port': port,
                'verifiedForIp': False, 'verificationCode': error.verify_code,
                **({'serverName': hostname} if hostname else {}),
                'reason': '系统信任库/目标身份验证未通过；自签名、私有 CA 或名称不匹配需复核'}
    except (OSError, ValueError):
        return {'available': False, 'status': 'unknown', 'target': target, 'port': port, 'reason': 'TLS 握手无有效记录'}


def ssh_banner(target, port, timeout):
    try:
        with socket.create_connection((target, port), timeout=max(timeout, 1)) as sock:
            sock.settimeout(max(timeout, 1))
            data = sock.recv(1024).decode('utf-8', errors='replace').strip()
            banner = next((line for line in data.splitlines() if line.startswith('SSH-')), '')
            if not banner:
                raise ValueError('No SSH banner')
            return {'available': True, 'status': 'completed', 'target': target, 'port': port, 'banner': banner[:300]}
    except (OSError, ValueError):
        return {'available': False, 'status': 'unknown', 'target': target, 'port': port, 'reason': '未取得 SSH 协议 Banner'}
