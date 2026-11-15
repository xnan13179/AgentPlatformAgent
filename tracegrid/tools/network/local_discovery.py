"""Interface-bound, TTL=1 local device discovery; only complete approved links may be queried."""
import ipaddress
import secrets
import selectors
import socket
import struct
import time
import uuid
from .udp_discovery import query, parse_reply, dns_name
from .ws_discovery import probe, parse_reply as parse_wsd


def eligible_interfaces(scope, interfaces):
    network = ipaddress.ip_network(scope)
    return [item for item in interfaces if ipaddress.ip_network(item['cidr']).subnet_of(network)]


def mdns_query():
    names = ['_services._dns-sd._udp.local', '_workstation._tcp.local', '_smb._tcp.local', '_http._tcp.local',
             '_ipp._tcp.local', '_printer._tcp.local', '_ssh._tcp.local', '_airplay._tcp.local', '_googlecast._tcp.local']
    return struct.pack('!6H', 0, 0, len(names), 0, 0, 0) + b''.join(dns_name(name) + struct.pack('!HH', 12, 0x8001) for name in names)


def local_discovery(scope, interfaces, ports, duration=4):
    selected = eligible_interfaces(scope, interfaces)
    if not selected or not ports:
        return {'available': True, 'status': 'skipped', 'hosts': [], 'reason': '仅在授权范围覆盖整个直连网段且设备查询已开启时发送本地多播/广播；不扩大范围'}
    network, found, traces = ipaddress.ip_network(scope), {}, []
    for interface in selected:
        sent, received, errors, rejected = 0, 0, [], 0
        identifiers = {uuid.uuid4().urn, uuid.uuid4().urn}
        with selectors.DefaultSelector() as selector:
            try:
                for port in ports:
                    channel = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    try:
                        channel.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                        channel.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(interface['ip']))
                        channel.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
                        channel.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
                        channel.bind((interface['ip'], 0))
                        channel.setblocking(False)
                        ident = secrets.randbits(16)
                        destination = '224.0.0.251' if port == 5353 else '239.255.255.250'
                        if port == 137:
                            destination = str(ipaddress.ip_network(interface['cidr']).broadcast_address)
                            payload = bytearray(query(port, ident)); payload[3] |= 0x10
                            packets = [bytes(payload)]
                        elif port == 5353:
                            packets = [mdns_query()]
                        elif port == 3702:
                            packets = [probe(value, legacy=index == 0) for index, value in enumerate(sorted(identifiers))]
                        else:
                            packets = [query(port, ident)]
                        for packet in packets:
                            channel.sendto(packet, (destination, port)); sent += 1
                        selector.register(channel, selectors.EVENT_READ, (port, ident))
                    except OSError as error:
                        errors.append({'port': port, 'error': error.errno}); channel.close()
                deadline = time.monotonic() + duration
                while selector.get_map() and time.monotonic() < deadline and received < 512:
                    for key, _ in selector.select(max(.001, deadline - time.monotonic())):
                        try:
                            data, peer = key.fileobj.recvfrom(16385)
                            received += 1
                            address = ipaddress.ip_address(peer[0])
                            port, ident = key.data
                            if address not in network or address not in ipaddress.ip_network(interface['cidr']):
                                rejected += 1; continue
                            if port in (137, 5353) and peer[1] != port:
                                rejected += 1; continue
                            record = parse_wsd(data, identifiers) if port == 3702 else parse_reply(port, data, ident)
                            if not record:
                                rejected += 1; continue
                            host = found.setdefault(peer[0], {'ip': peer[0], 'services': [], 'method': 'local_discovery'})
                            service = {'port': port, 'protocol': 'udp', 'status': 'open', 'peerPort': peer[1], **record}
                            if service not in host['services']: host['services'].append(service)
                        except (BlockingIOError, ConnectionResetError):
                            pass
                        except OSError as error:
                            errors.append({'port': key.data[0], 'error': error.errno})
                            selector.unregister(key.fileobj); key.fileobj.close()
            finally:
                for key in list(selector.get_map().values()): key.fileobj.close()
        traces.append({'interface': interface['name'], 'source': interface['ip'], 'cidr': interface['cidr'],
                       'sent': sent, 'datagrams': received, 'rejected': rejected, 'sendErrors': errors})
    return {'available': any(trace['sent'] for trace in traces), 'status': 'partial' if any(trace['sendErrors'] for trace in traces) else 'completed',
            'profile': 'interface-local-multicast', 'scope': scope, 'hosts': list(found.values()), 'interfaces': traces,
            'reason': '绑定实际网卡，以 TTL=1 查询 WS-Discovery、mDNS、SSDP 和 NBNS；只登记范围内有效协议回复，不抓取设备 URL'}
