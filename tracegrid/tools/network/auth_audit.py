"""Native 16-protocol authentication posture & anonymous/unauthenticated access auditor.

Covers Redis, Memcached, MongoDB, ZooKeeper, FTP, Telnet, VNC, SSH, SMB, RDP, WinRM,
MySQL, PostgreSQL, MSSQL, Oracle, and SNMP via bounded, strictly read-only protocol
handshakes and negotiation-flag checks. Never performs brute-forcing or stores passwords.
"""
import socket
import struct
from .service_audit import service_audit
from .services import http_connection

SUPPORTED_PROTOCOLS = (
    'redis', 'memcached', 'mongodb', 'zookeeper', 'ftp', 'telnet', 'vnc',
    'ssh', 'smb', 'rdp', 'winrm', 'mysql', 'postgresql', 'mssql', 'oracle', 'snmp',
)

PORT_TO_PROTOCOL = {
    21: 'ftp', 22: 'ssh', 23: 'telnet', 139: 'smb', 161: 'snmp', 445: 'smb',
    1433: 'mssql', 1521: 'oracle', 2181: 'zookeeper', 3306: 'mysql', 3389: 'rdp',
    5432: 'postgresql', 5900: 'vnc', 5901: 'vnc', 5985: 'winrm', 5986: 'winrm',
    6379: 'redis', 6380: 'redis', 11211: 'memcached', 27017: 'mongodb',
}


def _infer_protocol(port, service_hint=''):
    lower = (service_hint or '').lower()
    for name in SUPPORTED_PROTOCOLS:
        if name in lower:
            return name
    if 'postgres' in lower or 'pgsql' in lower:
        return 'postgresql'
    if 'ms-sql' in lower:
        return 'mssql'
    if 'ms-wbt' in lower:
        return 'rdp'
    if 'microsoft-ds' in lower or 'netbios' in lower:
        return 'smb'
    if 'wsman' in lower:
        return 'winrm'
    return PORT_TO_PROTOCOL.get(port, '')


def _check_zookeeper(target, port, timeout):
    with socket.create_connection((target, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(b'ruok\n')
        reply = sock.recv(512).decode('utf-8', 'replace').strip()
    if reply.startswith('imok'):
        return {
            'id': 'zookeeper-unauth', 'title': 'ZooKeeper 四字命令未认证访问', 'status': 'review',
            'detail': '发送只读 ruok 探针返回 imok，确认当前位置无需认证即可访问 ZooKeeper 管理四字命令。',
            'recommendation': '配置 ZooKeeper 4lw.commands.whitelist 并通过网络隔离和 SASL/ACL 限制访问来源。',
            'observationKey': 'zookeeperUnauth',
        }
    return {
        'id': 'zookeeper-unauth', 'title': 'ZooKeeper 四字命令访问控制', 'status': 'pass' if reply else 'unknown',
        'detail': 'ruok 探针未返回 imok，可能已禁用白名单或受访问控制限制。',
        'recommendation': '保持四字命令白名单最小化并限制监听来源。',
    }


def _check_ftp(target, port, timeout):
    with socket.create_connection((target, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        banner = sock.recv(1024).decode('utf-8', 'replace').strip()
        if not banner.startswith('220'):
            return {'id': 'ftp-posture', 'title': 'FTP 协议认证姿态', 'status': 'unknown',
                    'detail': '未收到标准 FTP 220 欢迎响应。', 'recommendation': '确认服务协议类型。'}
        sock.sendall(b'AUTH TLS\r\n')
        tls_reply = sock.recv(512).decode('utf-8', 'replace').strip()
        sock.sendall(b'USER anonymous\r\n')
        user_reply = sock.recv(512).decode('utf-8', 'replace').strip()
        anon_ok = False
        if user_reply.startswith('230'):
            anon_ok = True
        elif user_reply.startswith('331'):
            sock.sendall(b'PASS anonymous@tracegrid.invalid\r\n')
            pass_reply = sock.recv(512).decode('utf-8', 'replace').strip()
            anon_ok = pass_reply.startswith('230')
        try:
            sock.sendall(b'QUIT\r\n')
        except OSError:
            pass
    checks = []
    if anon_ok:
        checks.append({
            'id': 'ftp-anonymous', 'title': 'FTP 允许匿名登录', 'status': 'review',
            'detail': 'FTP 服务接受 anonymous 只读登录握手；未列出或读取目录文件。',
            'recommendation': '如非公开只读下载站，请禁用 FTP 匿名登录并改用 SFTP/FTPS。',
            'observationKey': 'ftpAnonymousAccess',
        })
    else:
        checks.append({
            'id': 'ftp-anonymous', 'title': 'FTP 匿名登录检查', 'status': 'pass',
            'detail': 'FTP 服务拒绝 anonymous 匿名登录。',
            'recommendation': '继续禁用匿名登录并定期审计账号权限。',
        })
    if not tls_reply.startswith('234'):
        checks.append({
            'id': 'ftp-cleartext', 'title': 'FTP 未启用 AUTH TLS 加密', 'status': 'review',
            'detail': 'FTP 对 AUTH TLS 未返回 234 协商响应，凭据与传输可能处于明文通道。',
            'recommendation': '启用 FTPS (TLS) 或迁移至 SFTP。',
            'observationKey': 'cleartextAuthProtocol',
        })
    return checks


def _check_telnet(target, port, timeout):
    with socket.create_connection((target, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        data = sock.recv(512)
    if data:
        return {
            'id': 'telnet-cleartext', 'title': 'Telnet 明文管理协议暴露', 'status': 'review',
            'detail': f'端口 {port} 返回 Telnet 协商/欢迎字节（{len(data)} 字节），认证与会话均未加密。',
            'recommendation': '停用 Telnet 远程管理，全面迁移至 SSHv2 并限制管理来源网段。',
            'observationKey': 'telnetExposed',
        }
    return {'id': 'telnet-cleartext', 'title': 'Telnet 协议观测', 'status': 'unknown',
            'detail': '连接建立但未收到 Telnet 协商数据。', 'recommendation': '核实端口用途。'}


def _check_vnc(target, port, timeout):
    with socket.create_connection((target, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        banner = sock.recv(32).decode('ascii', 'replace').strip()
        if not banner.startswith('RFB '):
            return {'id': 'vnc-auth', 'title': 'VNC 协议认证检查', 'status': 'unknown',
                    'detail': '未收到 RFB 协议握手头。', 'recommendation': '确认服务是否为 VNC。'}
        sock.sendall(b'RFB 003.008\n')
        sec_data = sock.recv(64)
    none_auth = len(sec_data) >= 2 and 1 in list(sec_data[1:1 + sec_data[0]])
    if none_auth:
        return {
            'id': 'vnc-no-auth', 'title': 'VNC 声明支持无认证登录 (Security Type None)', 'status': 'review',
            'detail': f'VNC 握手版本 {banner}，服务端协商列表中包含 Security Type 1 (None)。',
            'recommendation': '禁用 VNC 无认证模式，启用强认证并通过 SSH 隧道或 VPN 隔离访问。',
            'observationKey': 'vncNoAuth',
        }
    return {
        'id': 'vnc-auth', 'title': 'VNC 认证协商姿态', 'status': 'pass',
        'detail': f'VNC ({banner}) 未声明 Security Type None 匿名模式。',
        'recommendation': '仍建议限制 VNC 访问来源并启用 TLS/隧道封装。',
    }


def _check_ssh(target, port, timeout):
    with socket.create_connection((target, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        data = sock.recv(512).decode('utf-8', 'replace').strip()
    banner = next((line for line in data.splitlines() if line.startswith('SSH-')), '')
    if not banner:
        return {'id': 'ssh-posture', 'title': 'SSH 协议握手姿态', 'status': 'unknown',
                'detail': '未收到标准 SSH 协议版本头。', 'recommendation': '确认端口用途。'}
    legacy = banner.startswith(('SSH-1.', 'SSH-1.99'))
    return {
        'id': 'ssh-legacy-version' if legacy else 'ssh-posture',
        'title': 'SSH 声明支持旧版 SSHv1 协议' if legacy else 'SSH 协议版本姿态',
        'status': 'review' if legacy else 'pass',
        'detail': f'SSH 握手声明：{banner[:120]}。仅执行只读协议头检查，未尝试口令登录。',
        'recommendation': '停用 SSHv1 兼容、禁用弱算法与密码登录（优先公钥认证）并限制管理网段。',
        **({'observationKey': 'sshLegacyProtocol'} if legacy else {}),
    }


def _check_mysql(target, port, timeout):
    with socket.create_connection((target, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        pkt = sock.recv(1024)
    if len(pkt) < 6 or pkt[4] != 10:
        return {'id': 'mysql-handshake', 'title': 'MySQL 协议握手姿态', 'status': 'unknown',
                'detail': '未收到标准 MySQL v10 初始握手包。', 'recommendation': '确认端口服务类型。'}
    end = pkt.find(b'\x00', 5)
    version = pkt[5:end].decode('utf-8', 'replace')[:64] if end > 5 else 'unknown'
    cap_low = struct.unpack('<H', pkt[end + 10:end + 12])[0] if end > 0 and len(pkt) >= end + 12 else 0
    ssl_supported = bool(cap_low & 0x0800)
    return {
        'id': 'mysql-posture', 'title': 'MySQL 远程暴露与传输安全姿态',
        'status': 'review' if not ssl_supported else 'pass',
        'detail': f'MySQL/MariaDB 握手声明版本 {version}；TLS 能力位：{"已声明" if ssl_supported else "未声明"}。未尝试账号登录。',
        'recommendation': '限制数据库监听仅限内网业务来源，强制 TLS 连接并核对最小权限账号策略。',
        **({'observationKey': 'dbNoTlsAdvertised'} if not ssl_supported else {}),
    }


def _check_postgresql(target, port, timeout):
    with socket.create_connection((target, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(struct.pack('!II', 8, 80877103))
        reply = sock.recv(8)
    if reply == b'S':
        return {'id': 'postgresql-tls', 'title': 'PostgreSQL TLS 协商支持', 'status': 'pass',
                'detail': 'PostgreSQL 响应 SSLRequest 为 S（支持 TLS 升级）；未进行账号尝试。',
                'recommendation': '确认 pg_hba.conf 使用 hostssl 与 scram-sha-256 认证。'}
    if reply == b'N':
        return {'id': 'postgresql-tls', 'title': 'PostgreSQL 未启用 TLS 协商', 'status': 'review',
                'detail': 'PostgreSQL 响应 SSLRequest 为 N（拒绝 TLS 升级），远程连接可能明文传输。',
                'recommendation': '在 postgresql.conf 启用 ssl=on，并在 pg_hba.conf 限制远程来源与强制 scram-sha-256。',
                'observationKey': 'dbNoTlsAdvertised'}
    return {'id': 'postgresql-tls', 'title': 'PostgreSQL 协议观测', 'status': 'unknown',
            'detail': '未收到标准 PostgreSQL SSLRequest 响应。', 'recommendation': '确认服务类型。'}


def _check_mssql(target, port, timeout):
    # Standard TDS 7.x Pre-Login packet requesting VERSION and ENCRYPTION options
    # Option list: VERSION(0x00) at offset 11 len 6, ENCRYPTION(0x01) at offset 17 len 1, TERMINATOR(0xff)
    payload = bytes([
        0x00, 0x00, 0x0b, 0x00, 0x06,
        0x01, 0x00, 0x11, 0x00, 0x01,
        0xff,
        0x09, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,  # ENCRYPT_OFF request to observe server policy
    ])
    header = struct.pack('!BBHHBB', 0x12, 0x01, 8 + len(payload), 0, 1, 0)
    with socket.create_connection((target, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(header + payload)
        resp = sock.recv(512)
    if len(resp) < 16 or resp[0] != 0x04:
        return {'id': 'mssql-prelogin', 'title': 'MSSQL TDS 协议姿态', 'status': 'unknown',
                'detail': '未收到标准 MSSQL TDS Pre-Login 响应。', 'recommendation': '确认端口服务类型。'}
    body = resp[8:]
    enc_val = None
    idx = 0
    while idx + 5 <= len(body) and body[idx] != 0xff:
        opt = body[idx]
        off = struct.unpack('!H', body[idx + 1:idx + 3])[0]
        olen = struct.unpack('!H', body[idx + 3:idx + 5])[0]
        if opt == 0x01 and olen >= 1 and off < len(body):
            enc_val = body[off]
            break
        idx += 5
    enc_map = {0: 'ENCRYPT_OFF', 1: 'ENCRYPT_ON', 2: 'ENCRYPT_NOT_SUP', 3: 'ENCRYPT_REQ'}
    enc_label = enc_map.get(enc_val, f'UNKNOWN({enc_val})')
    weak = enc_val in (0, 2)
    return {
        'id': 'mssql-no-tls' if weak else 'mssql-prelogin',
        'title': 'MSSQL 未强制 TLS 传输加密' if weak else 'MSSQL TDS 加密协商姿态',
        'status': 'review' if weak else 'pass',
        'detail': f'MSSQL Pre-Login 返回加密标志：{enc_label}；未尝试任何账号认证。',
        'recommendation': '在 SQL Server 网络配置中启用 Force Encryption 并限制 1433 端口访问来源。',
        **({'observationKey': 'dbNoTlsAdvertised'} if weak else {}),
    }


def _check_smb(target, port, timeout):
    # Minimal SMB2 Negotiate Request (dialects: 2.0.2, 2.1, 3.0, 3.0.2, 3.1.1)
    smb2_hdr = (
        b'\xfeSMB' + struct.pack('<HH', 64, 0) + struct.pack('<I', 0)
        + struct.pack('<HH', 0, 1) + struct.pack('<II', 0, 0)
        + struct.pack('<Q', 0) + struct.pack('<II', 0, 0) + b'\x00' * 24
    )
    dialects = struct.pack('<5H', 0x0202, 0x0210, 0x0300, 0x0302, 0x0311)
    neg_body = struct.pack('<HHHHI', 36, 5, 0x0001, 0, 0) + b'\x00' * 16 + struct.pack('<Q', 0) + dialects
    packet = smb2_hdr + neg_body
    nbss = struct.pack('!I', len(packet))
    with socket.create_connection((target, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(nbss + packet)
        resp = sock.recv(1024)
    if len(resp) < 76 or resp[4:8] != b'\xfeSMB':
        return {'id': 'smb-negotiate', 'title': 'SMB 协议协商姿态', 'status': 'unknown',
                'detail': '未收到标准 SMB2 协商响应（可能为旧版 SMB1 或被拦截）。',
                'recommendation': '建议进一步检查 SMB 版本与访问控制策略。'}
    sec_mode = struct.unpack('<H', resp[70:72])[0]
    dialect = struct.unpack('<H', resp[72:74])[0]
    signing_required = bool(sec_mode & 0x02)
    dialect_name = {0x0202: 'SMB 2.0.2', 0x0210: 'SMB 2.1', 0x0300: 'SMB 3.0',
                    0x0302: 'SMB 3.0.2', 0x0311: 'SMB 3.1.1'}.get(dialect, hex(dialect))
    return {
        'id': 'smb-signing-not-required' if not signing_required else 'smb-negotiate',
        'title': 'SMB 未强制消息签名' if not signing_required else 'SMB 协议与签名姿态',
        'status': 'review' if not signing_required else 'pass',
        'detail': f'SMB2 协商返回协议 {dialect_name}，SecurityMode=0x{sec_mode:02x}（签名强制：{"是" if signing_required else "否"}）。未枚举共享或尝试登录。',
        'recommendation': '在兼容性验证后启用强制 SMB 消息签名并禁用 SMBv1，收敛 445 端口来源范围。',
        **({'observationKey': 'smbSigningNotRequired'} if not signing_required else {}),
    }


def _check_rdp(target, port, timeout):
    # Standard TPKT + X.224 Connection Request proposing legacy RDP security (requestedProtocols=0)
    neg_req = struct.pack('<BBHI', 0x01, 0x00, 8, 0x00000000)
    x224 = bytes([len(neg_req) + 6, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00]) + neg_req
    tpkt = struct.pack('!BBH', 3, 0, 4 + len(x224)) + x224
    with socket.create_connection((target, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(tpkt)
        resp = sock.recv(256)
    if len(resp) < 11 or resp[0] != 3 or resp[5] != 0xd0:
        return {'id': 'rdp-negotiation', 'title': 'RDP 安全协商姿态', 'status': 'unknown',
                'detail': '未收到标准 RDP X.224 Connection Confirm 响应。', 'recommendation': '确认端口用途。'}
    # Check RDP_NEG_RSP (0x02) vs RDP_NEG_FAILURE (0x03)
    legacy_ok = len(resp) >= 19 and resp[11] == 0x02 and struct.unpack('<I', resp[15:19])[0] == 0
    if legacy_ok:
        return {
            'id': 'rdp-legacy-security', 'title': 'RDP 接受非 NLA 旧式安全协商', 'status': 'review',
            'detail': 'X.224 协商返回 RDP_NEG_RSP (Standard RDP Security)，未强制要求网络级身份验证 (NLA/CredSSP)。',
            'recommendation': '在远程桌面策略中强制启用 NLA (CredSSP)，并通过堡垒机或 VPN 隔离 3389 端口。',
            'observationKey': 'rdpLegacySecurity',
        }
    return {
        'id': 'rdp-negotiation', 'title': 'RDP 安全协商姿态', 'status': 'pass',
        'detail': 'RDP 服务拒绝非 NLA 标准安全协商或要求升级 TLS/CredSSP。',
        'recommendation': '继续保持 NLA 强制要求并限制管理来源 IP。',
    }


def _check_oracle(target, port, timeout):
    data = b'(DESCRIPTION=(CONNECT_DATA=(COMMAND=ping)))'
    pkt_len = 58 + len(data)
    header = struct.pack('!HHBBH', pkt_len, 0, 1, 0, 0)
    connect_hdr = struct.pack('!HHHHHHHIHHIIBB', 313, 300, 0, 2048, 32767, 0x4f98, 0, 1, len(data), 58, 0, 0, 0, 0)
    with socket.create_connection((target, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(header + connect_hdr + data)
        resp = sock.recv(512)
    text = resp.decode('utf-8', 'replace')
    if len(resp) >= 8 and resp[4] in (2, 4, 11):
        return {
            'id': 'oracle-tns-listener', 'title': 'Oracle TNS Listener 远程可达',
            'status': 'review' if 'VSNNUM=' in text or resp[4] == 2 else 'pass',
            'detail': f'Oracle TNS 端口 {port} 响应类型码 {resp[4]}（{len(resp)} 字节）；仅发送只读 TNS ping，未尝试数据库登录。',
            'recommendation': '配置 Oracle Valid Node Checking (TCP.INVITED_NODES) 与 TNS 访问限制，避免 1521 暴露在非业务网段。',
        }
    return {'id': 'oracle-tns-listener', 'title': 'Oracle TNS 协议观测', 'status': 'unknown',
            'detail': f'端口 {port} 已连接但未返回标准 TNS 响应包。', 'recommendation': '确认端口服务类型。'}


def _check_snmp(target, port, timeout):
    # Minimal SNMPv2c GetRequest for sysDescr.0 (1.3.6.1.2.1.1.1.0) with default community "public"
    pkt = bytes.fromhex(
        '302902010104067075626c6963a01c020412345678020100020100300e300c06082b060102010101000500'
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.sendto(pkt, (target, port))
        resp, _ = sock.recvfrom(1024)
    except OSError:
        return {
            'id': 'snmp-public-community', 'title': 'SNMP 默认只读团体字检查', 'status': 'unknown',
            'detail': f'UDP/{port} 未收到 SNMPv2c public 响应（可能已修改团体字、启用 SNMPv3 或被防火墙过滤）。',
            'recommendation': '确认生产环境使用 SNMPv3 认证加密并限制网管来源 IP。',
        }
    finally:
        sock.close()
    if resp and resp[0] == 0x30 and b'\xa2' in resp:
        return {
            'id': 'snmp-public-community', 'title': 'SNMP 响应默认只读团体字 (public)', 'status': 'review',
            'detail': f'UDP/{port} 对 SNMPv2c GetRequest(sysDescr, community=public) 返回 GetResponse（{len(resp)} 字节），存在设备与系统信息泄露风险。',
            'recommendation': '禁用 SNMPv1/v2c 默认团体字 public/private，升级至 SNMPv3 (authPriv) 并配置访问控制列表。',
            'observationKey': 'snmpPublicCommunity',
        }
    return {
        'id': 'snmp-public-community', 'title': 'SNMP 默认团体字检查', 'status': 'pass',
        'detail': f'UDP/{port} 未返回 SNMP GetResponse。',
        'recommendation': '保持 SNMPv3 与来源白名单配置。',
    }


def _check_winrm(target, port, timeout):
    conn = http_connection(target, port, timeout, encrypted=(port == 5986), verify=False)
    try:
        conn.request('POST', '/wsman', body=b'', headers={'User-Agent': 'TraceGrid-AuthAudit/2', 'Connection': 'close'})
        resp = conn.getresponse()
        auth_hdr = resp.getheader('WWW-Authenticate') or ''
        basic = 'basic' in auth_hdr.lower()
        return {
            'id': 'winrm-auth', 'title': 'WinRM 远程管理认证配置',
            'status': 'review' if (basic or port == 5985) else 'pass',
            'detail': f'WinRM /wsman 返回 HTTP {resp.status}，WWW-Authenticate: {auth_hdr or "未声明"}。',
            'recommendation': '禁用 WinRM HTTP/5985 与 Basic 明文认证，改用 HTTPS/5986 + Kerberos 并限制管理来源。',
            **({'observationKey': 'cleartextAuthProtocol'} if (basic or port == 5985) else {}),
        }
    finally:
        conn.close()


def service_auth_audit(target, port, timeout=2.0, service='', encrypted=False, hostname=None):
    """Run defensive authentication-posture & unauthenticated-access audit across 16 protocols."""
    proto = _infer_protocol(port, service)
    base = {'target': target, 'port': port, 'protocol': proto or 'unknown',
            'profile': 'native-auth-posture', **({'serverName': hostname} if hostname else {})}
    if not proto:
        return {**base, 'available': False, 'status': 'skipped', 'checks': [], 'observations': {},
                'reason': f'端口 {port} 未匹配多协议认证审计支持的 16 类协议，已跳过。'}

    if proto in ('redis', 'memcached', 'mongodb'):
        delegated = service_audit(target, port, timeout, service=proto, encrypted=encrypted, hostname=hostname)
        return {**delegated, 'profile': 'native-auth-posture', 'protocol': proto}

    wait = max(1.0, min(float(timeout) * 2.0, 4.0))
    handlers = {
        'zookeeper': _check_zookeeper,
        'ftp': _check_ftp,
        'telnet': _check_telnet,
        'vnc': _check_vnc,
        'ssh': _check_ssh,
        'mysql': _check_mysql,
        'postgresql': _check_postgresql,
        'mssql': _check_mssql,
        'smb': _check_smb,
        'rdp': _check_rdp,
        'oracle': _check_oracle,
        'snmp': _check_snmp,
        'winrm': _check_winrm,
    }
    checks = []
    observations = {}
    try:
        res = handlers[proto](target, port, wait)
        raw = res if isinstance(res, list) else [res]
        for item in raw:
            obs_key = item.pop('observationKey', None)
            if obs_key:
                observations[obs_key] = True
            checks.append(item)
    except OSError:
        return {**base, 'available': False, 'status': 'unknown', 'checks': [{
            'id': f'{proto}-connect', 'title': f'{proto.upper()} 认证姿态探测', 'status': 'unknown',
            'detail': f'无法连接 {target}:{port} 或握手超时；未判断认证安全性。',
            'recommendation': '确认目标服务可达后重试。',
        }], 'observations': {}, 'reason': f'连接 {target}:{port} ({proto}) 失败或超时。'}

    return {
        **base,
        'available': True,
        'status': 'partial' if any(c['status'] == 'unknown' for c in checks) else 'completed',
        'checks': checks,
        'observations': observations,
        'reason': f'完成 {proto.upper()} 协议深度只读认证与传输安全姿态检查（{len(checks)} 项）；未执行暴力破解。',
    }
