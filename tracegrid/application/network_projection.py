"""Graph projection uses explicit reachability observations, never inferred switch edges."""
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
    elif tool in ('neighbor_inventory', 'neighbor_refresh', 'arp_probe', 'udp_discovery', 'local_discovery', 'dns_cache', 'dns_ptr', 'nmap_host_probes', 'nmap_discovery', 'nmap_services', 'device_identity', 'nmap_smb_identity', 'naabu_discovery', 'zmap_discovery', 'response_verify'):
        observations = record.get('hosts', [])
    for observation in observations:
        asset = node(observation['ip'])
        if tool in ('neighbor_inventory', 'neighbor_refresh'):
            asset.update(source='操作系统邻居缓存 · 当前在线状态待复核', mac=observation.get('mac'), neighborState=observation.get('neighborState'))
        if tool == 'arp_probe':
            asset['source'] = observation.get('observation', 'ARP 地址解析；可能存在代理 ARP')
        if tool in ('dns_cache', 'dns_ptr'):
            asset['source'] = '系统 DNS 缓存 · 未确认在线' if tool == 'dns_cache' else 'DNS 反向名称 · 未确认在线'
        if tool == 'local_discovery':
            asset['source'] = '同网段设备发现 · 已收到有效协议回复'
        previous = seen.get(asset['id'])
        weak = tool in ('neighbor_inventory', 'neighbor_refresh', 'dns_cache', 'dns_ptr') or tool == 'arp_probe' and not observation.get('liveReply')
        asset['observationState'] = 'responded' if not weak or (previous or {}).get('observationState') == 'responded' else 'candidate'
        asset['groupKey'] = '已响应资源' if asset['observationState'] == 'responded' else '未确认在线的资源线索'
        if weak and previous and previous.get('observationState') == 'responded':
            asset['source'] = previous['source']
        services = observation.get('services', [])
        opened = [p for p in services if p['status'] == 'open']
        asset['openPorts'] = sorted(set((previous or {}).get('openPorts', []) + [p['port'] for p in opened if p.get('protocol', 'tcp') == 'tcp']))
        asset['services'] = list(dict.fromkeys((previous or {}).get('services', []) + [
            f"{p.get('protocol', 'tcp').upper()}/{p['port']}" + (' · ' + ('端口推定 ' if p.get('method') == 'table' else '') + ' '.join(filter(None, [p.get('service'), p.get('product'), p.get('version')])) if p.get('service') else '') for p in opened]))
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
        asset['groupKey'] = asset['type'] if asset['observationState'] == 'responded' else asset['groupKey']
        if asset['observationState'] == 'candidate': asset['type'] = '地址记录'
        if previous:
            patch = {key: asset[key] for key in ('name', 'type', 'identity', 'openPorts', 'services', 'discoveryMethods', 'hostnames', 'mac', 'vendor', 'observationState', 'groupKey', 'verification') if key in asset and asset[key] is not None}
            operation(run, '更新服务观测 ' + asset['ip'], '服务身份为工具观测/对端声明，非漏洞验证',
                      change={'patch': {'id': asset['id'], **patch,
                                        'source': asset['source']}}, evidence=ref)
        else:
            operation(run, ('登记资源线索 ' if weak else '发现网络资产 ') + asset['ip'], observation.get('observation') or (asset['source'] if weak else '有实际探测响应；不推断设备类型或物理连接'), change={'node': asset}, evidence=ref)
        # Positive Echo or TCP replies have one known observer and target, not a physical path.
        tcp_response = tool in ('tcp_connect', 'nmap_discovery', 'nmap_services', 'device_identity', 'nmap_smb_identity', 'naabu_discovery', 'zmap_discovery') and (any(p['status'] in ('open', 'closed') for p in services) or observation.get('reason') == 'tcp-refused')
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
