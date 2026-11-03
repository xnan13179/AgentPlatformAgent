"""Bounded unicast NBNS, mDNS and SSDP queries. No credentials, broadcasts or URL following."""
import secrets
import selectors
import socket
import struct
import time
import uuid
from .ws_discovery import probe, parse_reply as parse_wsd

UDP_DISCOVERY_PORTS = (137, 1900, 3702, 5353)


def dns_name(name):
    return b''.join(bytes([len(part)]) + part.encode('ascii') for part in name.split('.')) + b'\0'


def read_name(data, offset, depth=0):
    if depth > 12:
        raise ValueError('DNS compression loop')
    parts = []
    for _ in range(128):
        size = data[offset]
        offset += 1
        if not size:
            return '.'.join(parts), offset
        if size & 0xc0 == 0xc0:
            pointer = ((size & 63) << 8) | data[offset]
            name, _ = read_name(data, pointer, depth + 1)
            return '.'.join(parts + [name]), offset + 1
        if size > 63 or offset + size > len(data):
            raise ValueError('Invalid DNS label')
        parts.append(data[offset:offset + size].decode('ascii', 'replace'))
        offset += size
    raise ValueError('DNS name too long')


def query(port, ident):
    if port == 3702:
        return probe(ident, legacy=True)
    if port == 137:
        wildcard = b'*' + b'\0' * 15
        encoded = ''.join(chr(65 + (value >> 4)) + chr(65 + (value & 15)) for value in wildcard).encode()
        return struct.pack('!6H', ident, 0, 1, 0, 0, 0) + bytes([32]) + encoded + b'\0' + struct.pack('!HH', 33, 1)
    if port == 5353:
        return struct.pack('!6H', 0, 0, 1, 0, 0, 0) + dns_name('_services._dns-sd._udp.local') + struct.pack('!HH', 12, 0x8001)
    if port == 1900:
        return b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n'
    raise ValueError('Unsupported UDP discovery port')


def parse_reply(port, data, ident):
    if port == 3702:
        return parse_wsd(data, {ident})
    if not 12 <= len(data) <= 4096:
        return None
    if port == 1900:
        lines = data.decode('utf-8', 'replace').split('\r\n')
        if not lines[0].startswith(('HTTP/1.1 200 ', 'HTTP/1.0 200 ')):
            return None
        headers = {key.strip().lower(): value.strip()[:300] for line in lines[1:] if ':' in line for key, value in [line.split(':', 1)]}
        if not (headers.get('st') or headers.get('usn')):
            return None
        return {'service': 'ssdp', 'identity': {key: headers[key] for key in ('server', 'st', 'usn') if key in headers}}
    try:
        transaction, flags, questions, answers, authorities, additionals = struct.unpack('!6H', data[:12])
        if not flags & 0x8000 or flags & 15 or transaction != (ident if port == 137 else 0):
            return None
        if questions + answers + authorities + additionals > 128 or not answers:
            return None
        offset, identities, valid = 12, [], False
        for _ in range(questions):
            _, offset = read_name(data, offset)
            offset += 4
        for _ in range(answers + authorities + additionals):
            name, offset = read_name(data, offset)
            kind, cls, ttl, length = struct.unpack('!HHIH', data[offset:offset + 10])
            offset += 10
            end = offset + length
            if end > len(data):
                return None
            if port == 137 and kind == 33 and cls == 1 and length:
                count = data[offset]
                if count * 18 + 1 > length:
                    return None
                identities += [data[offset + 1 + index * 18:offset + 16 + index * 18].decode('ascii', 'replace').strip() for index in range(min(count, 20))]
                valid = True
            if port == 5353 and cls & 0x7fff == 1 and name.lower().endswith('.local') and kind in (1, 12, 16, 28, 33):
                identities.append(name)
                if kind == 12:
                    value, _ = read_name(data, offset)
                    identities.append(value)
                valid = True
            offset = end
        if valid:
            return {'service': 'netbios-ns' if port == 137 else 'mdns', 'names': list(dict.fromkeys(identities))[:20]}
    except (IndexError, ValueError, struct.error):
        pass
    return None


def udp_discovery(target, ports, timeout):
    observations, errors = [], []
    with selectors.DefaultSelector() as selector:
        try:
            for port in ports:
                channel = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    channel.setblocking(False)
                    ident = uuid.uuid4().urn if port == 3702 else secrets.randbits(16)
                    channel.sendto(query(port, ident), (target, port))
                    selector.register(channel, selectors.EVENT_READ, (port, ident))
                except OSError:
                    channel.close()
                    errors.append(port)
            deadline = time.monotonic() + timeout
            received = 0
            while selector.get_map() and time.monotonic() < deadline and received < 64:
                for key, _ in selector.select(max(.001, deadline - time.monotonic())):
                    channel, (port, ident) = key.fileobj, key.data
                    try:
                        # SSDP/WSD may respond from another source port. Still require the exact target IP.
                        data, peer = channel.recvfrom(16385)
                        received += 1
                        if peer[0] != target or port in (137, 5353) and peer[1] != port:
                            continue
                        record = parse_reply(port, data, ident)
                        if not record: continue
                        observations.append({'port': port, 'protocol': 'udp', 'status': 'open', 'peerPort': peer[1], **record})
                        selector.unregister(channel)
                        channel.close()
                    except BlockingIOError:
                        continue
                    except OSError:
                        selector.unregister(channel)
                        channel.close()
        finally:
            for key in list(selector.get_map().values()):
                key.fileobj.close()
    return {'available': not ports or len(errors) < len(ports), 'status': 'completed' if not errors else 'partial',
            'target': target, 'ports': observations, 'queriedPorts': list(ports), 'sendErrors': errors,
            'hosts': [{'ip': target, 'services': observations, 'method': 'udp_discovery'}] if observations else [],
            'reason': '只登记实际且协议格式有效的 UDP 回复；无响应不判定端口关闭或设备不存在'}
