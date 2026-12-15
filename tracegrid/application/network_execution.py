"""Bounded batch workers. Results are returned to the workflow for atomic persistence."""
from concurrent.futures import ThreadPoolExecutor
import ipaddress


def execute_unit(tools, tool, request, unit):
    if tool in ('nuclei_checks', 'device_identity', 'web_audit', 'http_headers', 'service_audit',
                'service_fingerprint', 'js_audit', 'service_auth_audit', 'app_exposure_audit', 'dir_audit', 'web_posture_audit'):
        request = {**request, 'templateIds': unit.get('templateIds', []), 'scheme': unit.get('scheme') or request.get('scheme'),
                   'service': unit.get('service', '')}
    def collect(target):
        try:
            return tools.execute(tool, request, target, unit['ports'])
        except NotImplementedError:
            return {'available': False, 'status': 'skipped', 'target': target, 'reason': '当前工具不支持此操作，已跳过；继续其他检查'}
        except Exception as error:
            return {'available': False, 'status': 'unknown', 'target': target,
                    'errorType': type(error).__name__, 'reason': '原子操作失败；保留其他结果并继续后续检查'}

    if 'scopes' in unit:
        network = ipaddress.ip_network(request['scope'])
        if len(unit['scopes']) > 4 or any(not ipaddress.ip_network(scope).subnet_of(network) for scope in unit['scopes']):
            raise ValueError('扫描器子批次超出任务范围或并发限制')
        def scan(scope):
            return execute_unit(tools, tool, request, {'target': None, 'ports': unit['ports'], 'scope': scope})
        with ThreadPoolExecutor(max_workers=4) as pool:
            records = list(pool.map(scan, unit['scopes']))
        return {'available': any(record.get('available') for record in records),
                'status': 'skipped' if all(record.get('status') == 'skipped' for record in records) else 'partial' if any(has_gaps(record) for record in records) else 'completed',
                'profile': tool + '-scope-batch', 'records': records,
                'hosts': [host for record in records for host in record.get('hosts', [])]}
    if 'targets' in unit:
        # Only already validated scope addresses may enter workers, even when restoring saved units.
        network = ipaddress.ip_network(request['scope'])
        if any(ipaddress.ip_address(target) not in network for target in unit['targets']):
            raise ValueError('批次目标超出任务范围')
        with ThreadPoolExecutor(max_workers=64 if tool == 'arp_probe' else 32) as pool:
            records = list(pool.map(collect, unit['targets']))
        hosts = []
        for record in records:
            if tool in ('arp_probe', 'udp_discovery', 'dns_ptr', 'response_verify'):
                hosts.extend(record.get('hosts', []))
                continue
            observed = record.get('reply') if tool == 'icmp_echo' else any(port.get('status') in ('open', 'closed') for port in record.get('ports', []))
            if observed:
                hosts.append({'ip': record['target'], 'services': record.get('ports', []), 'method': tool})
        return {'available': all(item.get('available') for item in records),
                'status': 'skipped' if records and all(item.get('status') == 'skipped' for item in records)
                          else 'partial' if tool == 'response_verify' and any(has_gaps(item) for item in records) else 'completed',
                'profile': tool + '-batch', 'records': records, 'hosts': hosts,
                'attempted': len(records), 'responded': len(hosts),
                'unanswered': len(records) - len(hosts),
                'reason': (f"已查询 {len(records)} 个地址，获得 {len(hosts)} 条名称线索；DNS 不是目标在线证明" if tool == 'dns_ptr'
                           else f"已检查 {len(records)} 个地址，{len(hosts)} 个有响应；无响应不等于不存在")}
    if 'scope' in unit:
        child = ipaddress.ip_network(unit['scope'])
        if not child.subnet_of(ipaddress.ip_network(request['scope'])):
            raise ValueError('子批次超出任务范围')
        child_request = {**request, 'scope': str(child)}
        if tool in ('nmap_discovery', 'nmap_host_probes', 'naabu_discovery', 'fast_port_discovery') and unit['ports']:
            if any(port not in request['ports'] for port in unit['ports']):
                raise ValueError('扫描器子批次端口超出任务范围')
            child_request['ports'] = unit['ports']
        try:
            return tools.execute(tool, child_request, unit['target'], unit['ports'])
        except NotImplementedError:
            return {'available': False, 'status': 'skipped', 'scope': str(child), 'hosts': [], 'reason': '当前工具不支持此操作，已跳过；继续其他检查'}
        except Exception as error:
            return {'available': False, 'status': 'unknown', 'scope': str(child), 'hosts': [],
                    'errorType': type(error).__name__, 'reason': '扫描器子批次失败；其他批次证据保留'}
    return collect(unit['target'])


def has_gaps(result):
    if result.get('profile') == 'response-verification':
        return result.get('verificationState') == 'limited' or result.get('status') != 'completed'
    if not result.get('available') or result.get('status') in ('unknown', 'partial'):
        return True
    if any(isinstance(port, dict) and port.get('status') in ('timeout', 'error') for port in result.get('ports', [])):
        return True
    return any(has_gaps(record) for record in result.get('records', []))
