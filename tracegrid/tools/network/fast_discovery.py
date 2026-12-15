"""Native concurrent host-survival and multi-port TCP reachability discovery."""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import socket


def _tcp_probe(ip, port, timeout):
    try:
        with socket.create_connection((ip, port), timeout=max(0.2, min(float(timeout), 2.0))):
            return True
    except OSError:
        return False


def fast_port_discovery(scope, ports, timeout=1.0, target=None):
    """Bounded concurrent TCP reachability discovery across an authorized IPv4 scope."""
    network = ipaddress.ip_network(scope)
    if target:
        targets = [target]
    elif network.prefixlen == 32:
        targets = [str(network.network_address)]
    else:
        targets = [str(ip) for ip in network.hosts()][:256]

    jobs = [(ip, port) for ip in targets for port in ports]
    found = {}
    if jobs:
        with ThreadPoolExecutor(max_workers=min(64, len(jobs))) as pool:
            results = list(pool.map(lambda pair: (pair[0], pair[1], _tcp_probe(pair[0], pair[1], timeout)), jobs))
        for ip, port, is_open in results:
            if is_open:
                found.setdefault(ip, []).append({'port': port, 'protocol': 'tcp', 'status': 'open'})

    hosts = [{'ip': ip, 'services': sorted(services, key=lambda item: item['port'])}
             for ip, services in sorted(found.items())]
    return {
        'available': True,
        'status': 'completed',
        'profile': 'native-fast-port-discovery',
        'attempted': len(targets),
        'hosts': hosts,
        'reason': f'并发存活与端口探测检查 {len(targets)} 个地址（{len(ports)} 端口），记录 {len(hosts)} 台主机存在开放端口响应。',
    }
