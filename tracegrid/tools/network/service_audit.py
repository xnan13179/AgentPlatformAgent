"""Bounded protocol checks for unauthenticated metadata access; never read application records."""
import http.client
import ipaddress
import json
import re
import socket
import ssl
import struct
import time
from .services import http_connection

MAX_REPLY = 65536


def _safe_version(value):
    return value[:80] if isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9._+~-]{1,80}', value) else ''


def _check(ident, title, status, detail, recommendation=''):
    return {'id': ident, 'title': title, 'status': status, 'detail': detail, 'recommendation': recommendation}


def _receive(sock, complete, deadline, limit=MAX_REPLY):
    value = b''
    while len(value) < limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('Protocol response budget reached')
        sock.settimeout(min(remaining, 2))
        chunk = sock.recv(min(4096, limit - len(value)))
        if not chunk:
            break
        value += chunk
        if complete(value):
            return value
    if not complete(value):
        raise ValueError('Incomplete or oversized protocol response')
    return value


def _connect(target, port, wait, encrypted, hostname):
    sock = socket.create_connection((target, port), timeout=wait)
    if encrypted:
        try:
            sock = ssl._create_unverified_context().wrap_socket(sock, server_hostname=hostname or target)
        except Exception:
            sock.close()
            raise
    return sock


def _redis(target, port, wait, encrypted, hostname):
    def complete(value):
        line, separator, body = value.partition(b'\r\n')
        return bool(separator and (line.startswith(b'-') or line.startswith(b'$') and line[1:].isdigit()
                                  and len(body) >= int(line[1:]) + 2))
    with _connect(target, port, wait, encrypted, hostname) as sock:
        sock.sendall(b'*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n')
        raw = _receive(sock, complete, time.monotonic() + 5)
    if re.match(rb'-(?:NOAUTH|NOPERM|DENIED)\b', raw):
        return {'protocol': 'redis', 'observations': {'metadataAccessDenied': True},
                'checks': [_check('redis-info', 'Redis 无凭据元数据访问', 'pass',
                    'INFO server 被认证、ACL 或保护策略拒绝；仅说明此命令受到限制。')]}
    line, _, body = raw.partition(b'\r\n')
    if not line.startswith(b'$') or not line[1:].isdigit():
        raise ValueError('No valid Redis bulk response')
    values = dict(re.findall(rb'(?m)^([a-z_]+):([^\r\n]*)', body[:int(line[1:])]))
    version = _safe_version(values.get(b'redis_version', b'').decode('ascii', 'ignore'))
    if not version:
        raise ValueError('Missing Redis signature')
    return {'protocol': 'redis', 'observations': {'redisInfoWithoutAuth': True, 'version': version},
            'checks': [_check('redis-info', 'Redis 无凭据元数据访问', 'review',
                f'未发送 AUTH，INFO server 返回有效 Redis {version} 服务信息；未读取键值或配置。',
                '限制监听和可信来源，为业务用户配置 ACL；复测无凭据 INFO 是否被拒绝。')]}


def _memcached(target, port, wait, encrypted, hostname):
    with _connect(target, port, wait, encrypted, hostname) as sock:
        sock.sendall(b'stats\r\n')
        raw = _receive(sock, lambda value: value.endswith(b'END\r\n') or value.startswith((b'ERROR\r\n', b'CLIENT_ERROR', b'SERVER_ERROR')),
                       time.monotonic() + 5)
    values = dict(re.findall(rb'(?m)^STAT ([a-z_]+) ([^\r\n]+)', raw))
    version = _safe_version(values.get(b'version', b'').decode('ascii', 'ignore'))
    if not raw.endswith(b'END\r\n') or not version or not values.get(b'uptime', b'').isdigit():
        raise ValueError('No valid Memcached statistics response')
    return {'protocol': 'memcached', 'observations': {'memcachedStatsWithoutAuth': True, 'version': version},
            'checks': [_check('memcached-stats', 'Memcached 无凭据统计访问', 'review',
                f'未提供凭据的 stats 返回 Memcached {version} 统计字段；未查询缓存项、键名或业务数据。',
                '仅绑定可信接口并限制来源；评估协议认证或网关隔离，再复测无凭据 stats。')]}


def _http_request(target, port, wait, encrypted, hostname, path):
    connection = http_connection(target, port, wait, encrypted, hostname, verify=False)
    try:
        connection.request('GET', path, headers={'User-Agent': 'TraceGrid-ServiceAssessment/1',
                                               'Accept': 'application/json', 'Connection': 'close'})
        reply = connection.getresponse()
        deadline, chunks, length = time.monotonic() + 5, [], 0
        read = getattr(reply, 'read1', reply.read)
        while length <= MAX_REPLY:
            if time.monotonic() >= deadline:
                raise TimeoutError('HTTP metadata response budget reached')
            part = read(min(4096, MAX_REPLY + 1 - length))
            if not part:
                break
            chunks.append(part); length += len(part)
        if length > MAX_REPLY:
            raise ValueError('Oversized HTTP metadata response')
        data = b''.join(chunks)
        # Bodies, host names, cluster names and HTTP auth/cookie values are not returned as evidence.
        try:
            parsed = json.loads(data)
        except (ValueError, UnicodeError):
            parsed = None
        return reply.status, parsed, data.strip() == b'OK'
    finally:
        connection.close()


def _elasticsearch(target, port, wait, encrypted, hostname):
    code, root, _ = _http_request(target, port, wait, encrypted, hostname, '/')
    if code in (401, 403):
        return {'protocol': 'http', 'observations': {'metadataAccessDenied': True},
                'checks': [_check('elastic-access', '搜索服务元数据访问', 'pass',
                    f'无凭据 GET / 返回 HTTP {code}；未据此确认产品或其他接口访问控制。')]}
    if (code != 200 or not isinstance(root, dict) or not isinstance(root.get('version'), dict)
            or not isinstance(root.get('tagline'), str) or 'search' not in root['tagline'].lower()):
        raise ValueError('No valid Elasticsearch/OpenSearch signature')
    version = _safe_version(root['version'].get('number', ''))
    if not version or not any(key in root for key in ('cluster_uuid', 'cluster_name')):
        raise ValueError('Missing search cluster identity fields')
    try:
        status, health, _ = _http_request(target, port, wait, encrypted, hostname, '/_cluster/health')
    except (OSError, ValueError, http.client.HTTPException):
        # A later endpoint failure must not discard the already verified identity response.
        status, health = None, None
    valid = (status == 200 and isinstance(health, dict) and health.get('status') in ('green', 'yellow', 'red')
             and type(health.get('number_of_nodes')) is int)
    observations = {'elasticInfoWithoutAuth': True, 'version': version,
                    'elasticHealthWithoutAuth': valid, 'healthHttpStatus': status}
    checks = [_check('elastic-info', '搜索集群无凭据身份信息访问', 'review',
        f'未提供 Authorization，GET / 返回有效搜索服务 {version} 身份字段；未保存集群名。',
        '核对安全认证、监听和管理网络范围，限制非业务来源对集群 API 的访问。')]
    checks.append(_check('elastic-health', '搜索集群无凭据健康信息访问', 'review' if valid else 'pass' if status in (401, 403) else 'unknown',
        'GET /_cluster/health 返回有效集群状态与节点数字段；未访问索引或文档。' if valid
        else f'GET /_cluster/health 返回 HTTP {status}，未取得可公开读取的有效集群状态。' if status is not None
        else 'GET /_cluster/health 未返回完整、可核对的响应；已保留身份信息检查结果。',
        '为集群 API 启用适用身份认证与最小权限，修复后从同一采集位置复测。'))
    return {'protocol': 'elasticsearch', 'observations': observations, 'checks': checks}


def _docker(target, port, wait, encrypted, hostname):
    ping_code, _, ping = _http_request(target, port, wait, encrypted, hostname, '/_ping')
    code, info, _ = _http_request(target, port, wait, encrypted, hostname, '/version')
    if code in (401, 403):
        return {'protocol': 'http', 'observations': {'metadataAccessDenied': True},
                'checks': [_check('docker-version', '容器管理接口元数据访问', 'pass',
                    f'无凭据 GET /version 返回 HTTP {code}；未据此确认全部管理操作已受保护。')]}
    valid = (ping_code == 200 and ping and code == 200 and isinstance(info, dict)
             and isinstance(info.get('ApiVersion'), str) and isinstance(info.get('Version'), str)
             and any(key in info for key in ('Components', 'GoVersion', 'GitCommit')))
    if not valid:
        raise ValueError('No valid Docker API signature')
    return {'protocol': 'docker', 'observations': {'dockerApiWithoutAuth': True,
                'version': _safe_version(info['Version']), 'apiVersion': _safe_version(info['ApiVersion']),
                'plaintextTransport': not encrypted},
            'checks': [_check('docker-version', 'Docker API 无凭据访问', 'review',
                '未提供客户端证书或 Authorization，GET /_ping 返回 OK，GET /version 返回有效 Docker API 字段；未访问容器或执行管理操作。',
                '将远程管理入口置于可信管理网络，使用 SSH 或双向 TLS；复测匿名请求应被拒绝。')]}


def _bson_document(data, offset=0, depth=0):
    if depth > 6 or offset + 5 > len(data):
        raise ValueError('Invalid BSON document')
    size = struct.unpack_from('<i', data, offset)[0]
    end, cursor = offset + size, offset + 4
    if size < 5 or end > len(data) or data[end - 1] != 0:
        raise ValueError('Invalid BSON size')
    values = {}
    while cursor < end - 1:
        kind = data[cursor]; cursor += 1
        stop = data.find(b'\0', cursor, end)
        if stop < 0:
            raise ValueError('Invalid BSON key')
        key = data[cursor:stop].decode('utf-8', 'strict'); cursor = stop + 1
        if kind == 1:
            value = struct.unpack_from('<d', data, cursor)[0]; cursor += 8
        elif kind in (2, 13, 14):
            length = struct.unpack_from('<i', data, cursor)[0]; cursor += 4
            if length < 1 or cursor + length > end or data[cursor + length - 1] != 0:
                raise ValueError('Invalid BSON string')
            value = data[cursor:cursor + length - 1].decode('utf-8', 'strict'); cursor += length
        elif kind in (3, 4):
            value, cursor = _bson_document(data, cursor, depth + 1)
            if kind == 4: value = list(value.values())
        elif kind == 8:
            value = bool(data[cursor]); cursor += 1
        elif kind in (9, 17, 18):
            value = struct.unpack_from('<q', data, cursor)[0]; cursor += 8
        elif kind == 16:
            value = struct.unpack_from('<i', data, cursor)[0]; cursor += 4
        elif kind == 10:
            value = None
        elif kind == 7:
            value = None; cursor += 12
        elif kind == 5:
            length = struct.unpack_from('<i', data, cursor)[0]
            if length < 0: raise ValueError('Invalid BSON binary')
            cursor += 5 + length; value = None
        else:
            raise ValueError('Unsupported BSON metadata type')
        if cursor > end - 1:
            raise ValueError('BSON field exceeds document')
        values[key] = value
    return values, end


def _mongodb(target, port, wait, encrypted, hostname):
    # listDatabases nameOnly omits sizes and no database contents are queried. Names are discarded.
    fields = b'\x10listDatabases\0' + struct.pack('<i', 1) + b'\x08nameOnly\0\x01\x08authorizedDatabases\0\x00'
    fields += b'\x02$db\0' + struct.pack('<i', 6) + b'admin\0'
    doc = struct.pack('<i', len(fields) + 5) + fields + b'\0'
    payload = b'\0\0\0\0\0' + doc
    with _connect(target, port, wait, encrypted, hostname) as sock:
        sock.sendall(struct.pack('<iiii', len(payload) + 16, 701, 0, 2013) + payload)
        raw = _receive(sock, lambda value: len(value) >= 16 and 16 <= struct.unpack_from('<i', value)[0] <= MAX_REPLY
                       and len(value) >= struct.unpack_from('<i', value)[0], time.monotonic() + 5)
    length, _, response_to, opcode = struct.unpack_from('<iiii', raw)
    if opcode != 2013 or response_to != 701 or len(raw) < length or length < 26 or raw[20] != 0:
        raise ValueError('No valid MongoDB OP_MSG response')
    info, _ = _bson_document(raw[:length], 21)
    if info.get('ok') == 0 and info.get('code') in (13, 18):
        return {'protocol': 'mongodb', 'observations': {'metadataAccessDenied': True},
                'checks': [_check('mongo-databases', 'MongoDB 无凭据数据库清单访问', 'pass',
                    'listDatabases 被认证或权限检查拒绝；未读取数据库名称或业务数据。')]}
    if info.get('ok') != 1 or not isinstance(info.get('databases'), list):
        raise ValueError('MongoDB did not return database metadata')
    return {'protocol': 'mongodb', 'observations': {'mongoDatabaseListWithoutAuth': True,
                'databaseCount': len(info['databases'])},
            'checks': [_check('mongo-databases', 'MongoDB 无凭据数据库清单访问', 'review',
                f"未提供凭据的 listDatabases nameOnly 返回 {len(info['databases'])} 条数据库元数据；未保存数据库名、集合名或文档。",
                '启用访问控制并限制监听及来源，给业务账号最小权限；复测匿名数据库清单应被拒绝。')]}


def service_audit(target, port, timeout, service='', encrypted=False, hostname=None):
    """Inspect a named protocol, never infer a vulnerability from an open port alone."""
    ipaddress.IPv4Address(target)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Invalid service port')
    name = str(service).lower()
    handlers = [('redis', (6379, 6380), _redis), ('memcached', (11211,), _memcached),
                ('mongodb', (27017, 27018, 27019), _mongodb),
                ('elasticsearch', (9200,), _elasticsearch), ('docker', (2375, 2376), _docker)]
    chosen = next((item for item in handlers if item[0] in name or item[0] == 'elasticsearch' and 'opensearch' in name), None)
    chosen = chosen or next((item for item in handlers if port in item[1]), None)
    base = {'target': target, 'port': port, 'profile': 'service-security-audit',
            'encrypted': encrypted, **({'serverName': hostname} if hostname else {})}
    if not chosen:
        return {**base, 'available': False, 'status': 'skipped', 'checks': [], 'observations': {},
                'reason': '此协议暂无适用的已登记服务问题检查；未把开放端口当作漏洞。'}
    try:
        result = chosen[2](target, port, max(1, min(float(timeout) * 3, 3)), encrypted, hostname)
        checks = result['checks']
        return {**base, **result, 'available': True,
                'status': 'partial' if any(item['status'] == 'unknown' for item in checks) else 'completed',
                'reason': '；'.join(item['detail'] for item in checks)}
    except (OSError, ValueError, TypeError, struct.error, UnicodeError, http.client.HTTPException):
        return {**base, 'available': False, 'status': 'unknown', 'protocol': chosen[0], 'observations': {},
                'checks': [_check('protocol-response', chosen[0] + ' 协议问题检查', 'unknown',
                    '未获得完整、可核对的协议响应，未据此判断认证状态或存在问题。')],
                'reason': '协议响应不完整、不适用或被拒绝；未把无响应当作检查通过。'}
