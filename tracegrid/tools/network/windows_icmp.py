"""Use the Windows ICMP API directly; no driver, installer, shell or ping process per IP."""
import ctypes
import socket


class IpOptions(ctypes.Structure):
    _fields_ = [('ttl', ctypes.c_ubyte), ('tos', ctypes.c_ubyte), ('flags', ctypes.c_ubyte),
                ('size', ctypes.c_ubyte), ('data', ctypes.c_void_p)]


class EchoReply(ctypes.Structure):
    _fields_ = [('address', ctypes.c_uint32), ('status', ctypes.c_uint32), ('rtt', ctypes.c_uint32),
                ('size', ctypes.c_uint16), ('reserved', ctypes.c_uint16), ('data', ctypes.c_void_p),
                ('options', IpOptions)]


def echo(target, timeout):
    api = ctypes.WinDLL('iphlpapi.dll', use_last_error=True)
    api.IcmpCreateFile.restype = ctypes.c_void_p
    api.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
    api.IcmpSendEcho.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint16,
                                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32]
    api.IcmpSendEcho.restype = ctypes.c_uint32
    handle = api.IcmpCreateFile()
    if handle in (None, ctypes.c_void_p(-1).value):
        return {'available': False, 'status': 'unknown', 'target': target, 'reply': False, 'reason': '无法打开 Windows ICMP 接口'}
    try:
        request = ctypes.create_string_buffer(b'TraceGrid')
        buffer = ctypes.create_string_buffer(ctypes.sizeof(EchoReply) + len(request) + 8)
        address = int.from_bytes(socket.inet_aton(target), 'little')
        getattr(ctypes, 'set_last_error', lambda _: None)(0)
        count = api.IcmpSendEcho(handle, address, request, len(request) - 1, None, buffer, len(buffer), max(100, int(timeout * 1000)))
        error = getattr(ctypes, 'get_last_error', lambda: None)() if not count else None
        response = EchoReply.from_buffer(buffer)
        reply = bool(count and response.status == 0 and response.address == address)
        status = int(response.status) if count else error
        reason = {11002: '系统报告目标网络不可达', 11003: '系统报告目标主机不可达',
                  11010: 'ICMP Echo 请求超时'}.get(status, '未取得 Echo 回复')
        return {'available': True, 'status': 'completed', 'target': target, 'reply': reply,
                'method': 'windows-icmp-api', 'rttMs': response.rtt if reply else None,
                'replyCount': int(count), 'icmpStatus': status, 'apiErrorCode': error,
                'responseAddress': socket.inet_ntoa(int(response.address).to_bytes(4, 'little')) if count else None,
                'reason': '收到 ICMP Echo 回复' if reply else reason + '；不能据此判断主机不存在'}
    finally:
        api.IcmpCloseHandle(handle)
