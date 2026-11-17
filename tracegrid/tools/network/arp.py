"""On-link ARP resolution without Npcap: Windows IP Helper, macOS neighbor lookup, or a Linux packet socket."""
import ctypes
import ipaddress
import platform
import re
import socket
import struct
import subprocess
import time


def on_link(target, interfaces):
    address = ipaddress.ip_address(target)
    matches = [item for item in interfaces if address in ipaddress.ip_network(item['cidr'])]
    return max(matches, key=lambda item: ipaddress.ip_network(item['cidr']).prefixlen) if matches else None


def available():
    if platform.system() in ('Windows', 'Darwin'):
        return True, ''
    if platform.system() != 'Linux' or not hasattr(socket, 'AF_PACKET'):
        return False, '主动 ARP 仅支持 Windows IP Helper、macOS 邻居解析或 Linux packet socket'
    try:
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)):
            return True, ''
    except OSError:
        return False, 'Linux 主动 ARP 需要 CAP_NET_RAW；其他发现方式仍会执行'


def windows_resolve(target, source, diagnostic=None):
    api = ctypes.WinDLL('iphlpapi')
    api.SendARP.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    api.SendARP.restype = ctypes.c_uint32
    mac, length = ctypes.create_string_buffer(8), ctypes.c_uint32(8)
    result = api.SendARP(struct.unpack('=I', socket.inet_aton(target))[0],
                         struct.unpack('=I', socket.inet_aton(source))[0], mac, ctypes.byref(length))
    if diagnostic is not None:
        diagnostic.update(errorCode=int(result), returnedMacBytes=length.value,
                          errorName={0: 'SUCCESS', 5: 'ERROR_ACCESS_DENIED', 31: 'ERROR_GEN_FAILURE',
                                     50: 'ERROR_NOT_SUPPORTED', 67: 'ERROR_BAD_NET_NAME',
                                     1168: 'ERROR_NOT_FOUND'}.get(result, 'WINDOWS_ERROR'))
    if result or length.value != 6:
        return None
    return ':'.join(f'{value:02x}' for value in mac.raw[:6])


def parse_reply(frame, target, source):
    if len(frame) < 42 or frame[12:14] != b'\x08\x06':
        return None
    if frame[14:22] != struct.pack('!HHBBH', 1, 0x0800, 6, 4, 2):
        return None
    if frame[28:32] != socket.inet_aton(target) or frame[38:42] != socket.inet_aton(source):
        return None
    return ':'.join(f'{value:02x}' for value in frame[22:28])


def read_neighbor(target):
    result = subprocess.run(['arp', '-n', target], capture_output=True, text=True, timeout=2)
    match = re.search(r'\bat\s+([0-9a-f]{1,2}(?::[0-9a-f]{1,2}){5})\b', result.stdout, re.I)
    if not match:
        return None
    return ':'.join(part.zfill(2) for part in match.group(1).split(':'))


def darwin_resolve(target, timeout):
    cached = read_neighbor(target)
    if cached:
        return cached, False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as channel:
            channel.settimeout(max(.2, timeout))
            channel.sendto(b'\x00', (target, 9))
    except OSError:
        pass
    deadline = time.monotonic() + max(.2, timeout)
    while time.monotonic() < deadline:
        found = read_neighbor(target)
        if found:
            return found, True
        time.sleep(.05)
    return None, False


def linux_resolve(target, interface, timeout):
    import fcntl
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as channel:
        channel.bind((interface['name'], 0))
        request = struct.pack('256s', interface['name'].encode()[:15])
        mac = fcntl.ioctl(channel.fileno(), 0x8927, request)[18:24]
        source = interface['ip']
        packet = b'\xff' * 6 + mac + b'\x08\x06' + struct.pack('!HHBBH', 1, 0x0800, 6, 4, 1)
        packet += mac + socket.inet_aton(source) + b'\x00' * 6 + socket.inet_aton(target)
        channel.send(packet)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            channel.settimeout(max(.001, deadline - time.monotonic()))
            reply = parse_reply(channel.recv(2048), target, source)
            if reply:
                return reply
    return None


def arp_probe(target, timeout, interfaces):
    interface = on_link(target, interfaces)
    base = {'available': True, 'status': 'completed', 'target': target, 'hosts': [], 'profile': 'on-link-arp'}
    if not interface:
        return {**base, 'status': 'skipped', 'reason': '目标不在 Agent 直连网段，ARP 不能跨路由；由 TCP/UDP 继续发现'}
    base.update(sourceIp=interface['ip'], interface=interface.get('name', ''), onLinkCidr=interface['cidr'])
    try:
        system = platform.system()
        diagnostic = {}
        live = system == 'Linux'
        if system == 'Windows':
            mac = windows_resolve(target, interface['ip'], diagnostic)
            base.update(diagnostic=diagnostic, timeoutManagedBy='windows-ip-helper')
        elif system == 'Darwin':
            mac, live = darwin_resolve(target, timeout)
            base.update(timeoutManagedBy='darwin-neighbor-cache')
        else:
            mac = linux_resolve(target, interface, timeout)
        if not mac or int(mac[:2], 16) & 1 or int(mac.replace(':', ''), 16) == 0:
            reason = {67: 'Windows ARP 未收到目标回复（67）；可能不可达、链路隔离或目标当前未响应，不能据此断定不存在',
                      1168: 'Windows 未找到指定来源 IP（1168）；请检查网卡和来源地址',
                      5: 'Windows ARP 接口拒绝访问（5）', 50: '当前系统不支持此 ARP 接口（50）'}.get(diagnostic.get('errorCode'))
            return {**base, 'reason': reason or '未取得有效 ARP 解析；不能据此判断地址不存在'}
        if system == 'Windows':
            observation = 'Windows SendARP 地址解析，可能命中系统缓存；不单独断言当前在线'
        elif system == 'Darwin' and not live:
            observation = 'macOS 邻居缓存中的地址解析；不单独断言当前在线'
        elif system == 'Darwin':
            observation = 'macOS 发出地址解析后读到新的邻居记录；可能存在代理 ARP'
        else:
            observation = '收到目标 IPv4 地址的 ARP 回复；可能存在代理 ARP'
        return {**base, 'hosts': [{'ip': target, 'mac': mac, 'services': [], 'method': 'arp_probe',
                                  'observation': observation, 'liveReply': live}], 'reason': observation}
    except socket.timeout:
        return {**base, 'reason': '未收到 ARP 回复；不能据此判断地址不存在'}
    except (OSError, ValueError, AttributeError):
        return {**base, 'available': False, 'status': 'unknown', 'reason': 'ARP 接口不可用或权限不足；其他发现方式继续执行'}
