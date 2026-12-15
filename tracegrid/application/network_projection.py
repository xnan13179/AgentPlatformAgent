"""Graph projection uses explicit reachability observations, never inferred switch edges."""
import re
from .operations import node, operation
from ..domain.network.identity import describe


def inventory(run):
    assets = {}
    for op in run['operations']:
        value = op.get('change', {}).get('node')
        if value:
            assets[value['id']] = {**value}
        patch = op.get('change', {}).get('patch')
        if patch and patch['id'] in assets:
            assets[patch['id']].update(patch)
    return assets


def observe_hosts(run, tool, record, ref):
    seen = inventory(run)
    observations = []
    if tool == 'tcp_connect':
        observations = record.get('hosts', [])
        if any(p['status'] in ('open', 'closed') for p in record.get('ports', [])):
            observations = [{'ip': record['target'], 'services': [{'port': p['port'], 'status': p['status']} for p in record['ports']]}]
    elif tool == 'icmp_echo' and record.get('reply'):
        observations = [{'ip': record['target'], 'services': []}]
    elif tool == 'icmp_echo' and record.get('hosts'):
        observations = record['hosts']
    elif tool in ('neighbor_inventory', 'neighbor_refresh', 'arp_probe', 'udp_discovery', 'local_discovery', 'dns_cache', 'dns_ptr', 'nmap_host_probes', 'nmap_discovery', 'nmap_services', 'device_identity', 'nmap_smb_identity', 'naabu_discovery', 'zmap_discovery', 'response_verify', 'passive_subdomain_discovery', 'fast_port_discovery', 'service_fingerprint'):
        observations = record.get('hosts', [])
    elif tool.startswith('nmap_') and record.get('available') and record.get('target') and any(
            item.get('output', '').strip() and not re.search(r'(?im)^\s*(?:error|failed|timed\s*out|timeout)\b', item['output'])
            for item in record.get('scripts', [])):
        protocol = 'tls' if tool == 'nmap_tls_audit' else 'ssh' if tool == 'nmap_ssh_audit' else 'smb' if tool.startswith('nmap_smb') else 'rdp' if tool == 'nmap_rdp_audit' else 'database'
        observations = [{'ip': record['target'], 'services': [{'port': record['port'], 'status': 'open', 'service': protocol}]}]
    elif tool in ('http_headers', 'web_audit', 'service_audit', 'tls_certificate', 'ssh_banner',
                  'js_audit', 'service_auth_audit', 'app_exposure_audit', 'web_posture_audit') and record.get('available') and record.get('target') and record.get('port'):
        protocol = {'http_headers': 'https' if record.get('encrypted') else 'http', 'web_audit': 'https' if record.get('encrypted') else 'http',
                    'js_audit': 'https' if record.get('encrypted') else 'http',
                    'app_exposure_audit': 'https' if record.get('encrypted') else 'http',
                    'web_posture_audit': 'https' if record.get('encrypted') else 'http',
                    'service_audit': record.get('protocol', '未识别协议'), 'service_auth_audit': record.get('protocol', '未识别协议'),
                    'tls_certificate': 'ssl', 'ssh_banner': 'ssh'}[tool]
        observations = [{'ip': record['target'], 'services': [{'port': record['port'], 'status': 'open', 'service': protocol}],
                         'names': [record['serverName']] if record.get('serverName') else []}]
    for observation in observations:
        asset = node(observation['ip'])
        if tool in ('neighbor_inventory', 'neighbor_refresh'):
            asset.update(source='操作系统邻居缓存 · 当前在线状态待复核', mac=observation.get('mac'), neighborState=observation.get('neighborState'))
        if tool == 'arp_probe':
            asset['source'] = observation.get('observation', 'ARP 地址解析；可能存在代理 ARP')
        if tool in ('dns_cache', 'dns_ptr'):
            asset['source'] = '系统 DNS 缓存 · 未确认在线' if tool == 'dns_cache' else 'DNS 反向名称 · 未确认在线'
        if tool == 'passive_subdomain_discovery':
            asset['source'] = '公开情报源与 DNS 解析 · 未确认在线'
        if tool == 'local_discovery':
            asset['source'] = '同网段设备发现 · 已收到有效协议回复'
        previous = seen.get(asset['id'])
        weak = tool in ('neighbor_inventory', 'neighbor_refresh', 'dns_cache', 'dns_ptr', 'passive_subdomain_discovery') or tool == 'arp_probe' and not observation.get('liveReply')
        asset['observationState'] = 'responded' if not weak or (previous or {}).get('observationState') == 'responded' else 'candidate'
        asset['groupKey'] = '已响应资源' if asset['observationState'] == 'responded' else '未确认在线的资源线索'
        if weak and previous and previous.get('observationState') == 'responded':
            asset['source'] = previous['source']
        services = observation.get('services', [])
        opened = [p for p in services if p['status'] == 'open']
        asset['openPorts'] = sorted(set((previous or {}).get('openPorts', []) + [p['port'] for p in opened if p.get('protocol', 'tcp') == 'tcp']))
        asset['services'] = list(dict.fromkeys((previous or {}).get('services', []) + [
            f"{p.get('protocol', 'tcp').upper()}/{p['port']}" + (' · ' + ('端口推定 ' if p.get('method') == 'table' else '') + ' '.join(filter(None, [p.get('service'), p.get('product'), p.get('version'), ', '.join(p.get('webApps', [])[:3]) if p.get('webApps') else '', f"[{p['title']}]" if p.get('title') else ''])) if (p.get('service') or p.get('webApps') or p.get('title')) else '') for p in opened]))
        asset['discoveryMethods'] = list(dict.fromkeys((previous or {}).get('discoveryMethods', []) + [tool]))
        asset['hostnames'] = list(dict.fromkeys((previous or {}).get('hostnames', []) + observation.get('names', []) + [name for port in opened for name in port.get('names', [])]))
        if observation.get('mac'):
            asset['mac'] = observation['mac']
        if observation.get('vendor'):
            asset['vendor'] = observation['vendor']
        asset.update(describe(previous or asset, observation, ref))
        if asset['observationState'] == 'responded' and asset['name'] == asset['ip']:
            names = asset['hostnames'] + [entry['attributes']['computerName'] for entry in asset['identity']['observations'] if entry.get('attributes', {}).get('computerName')]
            if names:
                asset['name'] = names[0][:200]
        if asset['observationState'] == 'candidate':
            asset.update(type='地址记录', groupKey='未确认在线的资源线索')
        if previous:
            patch = {key: asset[key] for key in ('name', 'type', 'identity', 'openPorts', 'services', 'discoveryMethods', 'hostnames', 'mac', 'vendor', 'observationState', 'groupKey', 'verification') if key in asset and asset[key] is not None}
            operation(run, '更新服务观测 ' + asset['ip'], '服务身份为工具观测/对端声明，非漏洞验证',
                      change={'patch': {'id': asset['id'], **patch,
                                        'source': asset['source']}}, evidence=ref)
        else:
            operation(run, ('登记资源线索 ' if weak else '发现网络资产 ') + asset['ip'], observation.get('observation') or (asset['source'] if weak else '有实际探测响应；不推断设备类型或物理连接'), change={'node': asset}, evidence=ref)
        # Positive Echo or TCP replies have one known observer and target, not a physical path.
        tcp_response = tool in ('tcp_connect', 'nmap_discovery', 'nmap_services', 'device_identity', 'nmap_smb_identity', 'naabu_discovery', 'zmap_discovery', 'http_headers', 'web_audit', 'service_audit', 'tls_certificate', 'ssh_banner', 'fast_port_discovery', 'service_fingerprint', 'js_audit', 'service_auth_audit', 'app_exposure_audit', 'web_posture_audit') and (any(p['status'] in ('open', 'closed') for p in services) or observation.get('reason') == 'tcp-refused')
        udp_response = tool in ('udp_discovery', 'local_discovery') and any(p.get('protocol') == 'udp' and p['status'] == 'open' for p in services)
        if tool in ('icmp_echo', 'nmap_host_probes', 'response_verify') or tcp_response or udp_response:
            observer = 'agent-observer'
            if observer not in seen:
                operation(run, '登记采集视点', '执行此任务的 Agent；采集视点不是目标网段内推断的路由器', change={'node': {
                    **node('Agent', 'Agent 采集视点'), 'id': observer, 'type': '采集器', 'groupKey': '采集视点'}}, evidence=ref)
                seen[observer] = True
            method = '多协议复核响应' if tool == 'response_verify' else 'ICMP Echo' if tool == 'icmp_echo' else 'UDP 协议回复' if udp_response else 'Nmap 多报文响应' if tool == 'nmap_host_probes' else 'Nmap TCP 响应' if tool.startswith('nmap_') else 'TCP 响应'
            operation(run, '记录探测可达关系', f'只表示本次 Agent 到资产的 {method} 可达，不代表物理直连', change={'link': {
                'id': 'probe-' + asset['id'], 'source': observer, 'target': asset['id'], 'label': method + ' 探测可达 · 非物理连接', 'evidence': ref}}, evidence=ref)
        seen[asset['id']] = {**(previous or {}), **asset}
