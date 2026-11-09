"""A bounded second observation from independent protocols, never Ping-gated."""
from concurrent.futures import ThreadPoolExecutor
from ..tcp import check_target
from .icmp import icmp_echo
from .udp_discovery import udp_discovery


def verify_response(target, request):
    timeout = max(1.5, request['timeout'])
    calls = [lambda: {'available': True, 'status': 'completed', **check_target(target, request['ports'], timeout)}, lambda: icmp_echo(target, timeout)]
    if request.get('udpPorts'):
        calls.append(lambda: udp_discovery(target, request['udpPorts'], timeout))
    def collect(call):
        try:
            return call()
        except Exception:
            return {'available': False, 'status': 'unknown', 'reason': '此复核协议未完成；其他协议独立保留'}
    with ThreadPoolExecutor(max_workers=3) as pool:
        records = list(pool.map(collect, calls))
    for method, record in zip(('tcp_connect', 'icmp_echo', 'udp_discovery'), records):
        record['method'] = method
    hosts = [host for record in records for host in record.get('hosts', [])]
    tcp = records[0]
    if any(port.get('status') in ('open', 'closed') for port in tcp.get('ports', [])):
        hosts.append({'ip': target, 'services': tcp['ports']})
    if records[1].get('reply'):
        hosts.append({'ip': target, 'services': []})
    merged = {}
    for host in hosts:
        entry = merged.setdefault(host['ip'], {**host, 'services': []})
        entry['services'].extend(service for service in host.get('services', []) if service not in entry['services'])
    limited = any(record.get('available') is False or record.get('status') in ('unknown', 'partial', 'skipped', 'failed', 'error')
                  or any(port.get('status') == 'error' for port in record.get('ports', [])) for record in records)
    state = 'responded' if target in merged else 'limited' if limited else 'no_response'
    return {'available': True, 'status': 'partial' if limited else 'completed', 'profile': 'response-verification',
            'verificationState': state, 'target': target, 'hosts': list(merged.values()), 'records': records,
            'reason': '对本轮未确认的地址，以较长等待重新独立查询 TCP、ICMP 及已允许的 UDP；仍无响应不能认定地址不存在。'}
