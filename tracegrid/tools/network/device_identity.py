"""Bounded HTTP and IPP attribute queries; no print jobs or redirects."""
import http.client
import re
import ssl
import struct


def probe_identity(target, port, timeout, encrypted=False):
    conn = http.client.HTTPSConnection(target, port, timeout=max(2, timeout), context=ssl._create_unverified_context()) if encrypted else http.client.HTTPConnection(target, port, timeout=max(2, timeout))
    base = {'target': target, 'port': port, 'hosts': []}
    try:
        if port == 631:
            def attr(tag, name, value):
                a, b = name.encode(), value.encode()
                return bytes([tag]) + struct.pack('!H', len(a)) + a + struct.pack('!H', len(b)) + b
            body = b'\x02\x00\x00\x0b\x00\x00\x00\x01\x01' + attr(0x47, 'attributes-charset', 'utf-8') + attr(0x48, 'attributes-natural-language', 'en') + attr(0x45, 'printer-uri', f'ipp://{target}:{port}/ipp/print') + attr(0x44, 'requested-attributes', 'printer-make-and-model') + attr(0x44, '', 'printer-name') + attr(0x44, '', 'printer-info') + b'\x03'
            conn.request('POST', '/ipp/print', body, {'Content-Type': 'application/ipp', 'Connection': 'close'})
            response = conn.getresponse(); data = response.read(65537)
            if response.status != 200 or len(data) > 65536 or len(data) < 8 or data[2:4] != b'\x00\x00' or data[4:8] != b'\x00\x00\x00\x01':
                raise ValueError('IPP attributes unavailable')
            values, offset, name = {}, 8, ''
            while offset < len(data):
                tag = data[offset]; offset += 1
                if tag == 3: break
                if tag < 16: continue
                size = struct.unpack_from('!H', data, offset)[0]; offset += 2
                if size: name = data[offset:offset+size].decode('utf-8', 'replace')
                offset += size
                size = struct.unpack_from('!H', data, offset)[0]; offset += 2
                if offset + size > len(data): raise ValueError('truncated IPP')
                if name in ('printer-make-and-model', 'printer-name', 'printer-info'):
                    values[name] = data[offset:offset+size].decode('utf-8', 'replace')[:300]
                offset += size
            if not values: raise ValueError('no identity attributes')
            identity = {'protocol': 'ipp', **values}
        else:
            conn.request('GET', '/', headers={'User-Agent': 'TraceGrid-Identity/1', 'Connection': 'close'})
            response = conn.getresponse(); data = response.read(65536).decode('utf-8', 'replace')
            title = re.search(r'<title[^>]*>(.*?)</title>', data, re.I | re.S)
            identity = {'protocol': 'https' if encrypted else 'http', 'httpStatus': response.status,
                        'title': re.sub(r'\s+', ' ', title.group(1))[:200] if title else '',
                        'server': (response.getheader('Server') or '')[:200],
                        'poweredBy': (response.getheader('X-Powered-By') or '')[:200]}
        return {**base, 'available': True, 'status': 'completed', 'identity': identity,
                'hosts': [{'ip': target, 'services': [], 'identity': identity}],
                'reason': '读取设备声明属性；HTTPS 身份查询未验证证书，证书检查独立执行。'}
    except (OSError, ValueError, struct.error, http.client.HTTPException):
        return {**base, 'available': False, 'status': 'unknown', 'reason': '设备属性查询未取得有效结果；不据此猜测型号。'}
    finally:
        conn.close()
