"""Readable, evidence-only summaries. Raw records stay in storage for model review."""
import json
from .network.plan import SPECS
from .health import judge

STATES = {'completed': '已记录', 'partial': '部分完成', 'skipped': '已跳过',
          'unknown': '未确认', 'timeout': '超时', 'pass': '观察条件满足', 'review': '需要复核'}
PORT_STATES = {'open': '可连接', 'closed': '连接被拒绝', 'timeout': '未响应', 'error': '探测失败'}


def evidence_view(method, record, focus=None):
    if method == 'response_verify' and focus and record.get('profile') == 'response_verify-batch':
        target_record = next((item for item in record.get('records', []) if item.get('target') == focus), None)
        if target_record:
            return evidence_view(method, target_record, focus)
    status = record.get('status') or ('completed' if record.get('available', True) else 'unknown')
    if record.get('available') is False and status == 'completed':
        status = 'unknown'
    facts, observations, limits = [], [], []

    def fact(label, value):
        if value is not None and value != '':
            facts.append({'label': label, 'value': str(value)})

    fact('探测方式', SPECS[method][1] if method in SPECS else {
        'local-os-inventory': '操作系统资产信息', 'host-health-tool': '主机基线检查',
        'tcp-connect': 'TCP 连接探测', 'diagnostic-command': '系统诊断命令'}.get(method, 'Agent 工具记录'))
    fact('检查目标', focus or record.get('target') or record.get('scope'))
    if record.get('port'):
        fact('服务端口', record['port'])
    records = record.get('records', [])
    hosts = record.get('hosts', [])
    if focus:
        hosts = [host for host in hosts if host.get('ip') == focus]
    if 'hosts' in record:
        fact('记录的资源线索' if method in ('dns_cache', 'dns_ptr', 'neighbor_inventory', 'neighbor_refresh', 'arp_probe') else '记录的响应资源', len(hosts))
        if record.get('attempted') is not None:
            fact('已检查地址', record['attempted'])
        if records:
            incomplete = sum(item.get('available') is False or item.get('status') in ('unknown', 'partial', 'timeout', 'skipped') for item in records)
            if incomplete:
                fact('未完整执行的子操作', incomplete)
        for host in hosts[:8]:
            parts = [str(host.get('ip', '地址未返回'))]
            if host.get('mac'):
                parts.append('MAC ' + str(host['mac']))
            if host.get('names'):
                parts.append('名称 ' + '、'.join(map(str, host['names'][:4])))
            services = host.get('services', [])
            if services:
                parts.append('；'.join(port_description(port) for port in services[:8]))
            if host.get('observation'):
                parts.append(str(host['observation']))
            observations.append(' · '.join(parts))
        if len(hosts) > 8:
            limits.append(f'此处展示前 8 条，共 {len(hosts)} 条；完整记录已保留在任务证据中。')
        if method in ('neighbor_inventory', 'neighbor_refresh', 'dns_cache', 'dns_ptr'):
            limits.append('缓存或名称只提供资源线索，不能据此确认设备当前在线。')
        elif method == 'arp_probe':
            limits.append('地址解析可能来自缓存或代理 ARP，同 MAC 的多个地址不等于多台独立设备。')
        else:
            limits.append('协议响应只表示本次探测可达，不代表物理直连、完整资产清单或安全结论。')
        if not hosts:
            limits.append('本次未记录到资源；不能据此认定网段内没有其他设备。')
    if method == 'passive_subdomain_discovery':
        fact('公开情报源', f"{record.get('sourcesSucceeded', 0)}/{len(record.get('sources', {}))} 个完成")
        fact('发现域名', record.get('namesFound', 0))
        fact('解析到 IPv4 的域名', record.get('resolvedNames', 0))
        for source, result in record.get('sources', {}).items():
            fact('来源 · ' + source, f"{result.get('status')}；{result.get('namesFound', 0)} 个域名" if result.get('status') == 'completed' else result.get('reason', '查询失败'))
        limits.append('公开情报源和 DNS 只提供候选名称/IP，不代表当前在线，也未证明其属于用户组织；主动检查仍受任务授权范围约束。')
    if record.get('profile') == 'response-verification':
        state = record.get('verificationState')
        labels = {'responded': '收到实际协议响应', 'no_response': '已完成复核，本次未收到响应',
                  'limited': '复核受限，未能完整检查'}
        fact('资源线索复核结果', labels.get(state, '结果未记录'))
        limits.append('复核无响应不能证明设备离线或不存在；受限结果不能计为已复核。')
    if 'ports' in record:
        observations.extend(port_description(port) for port in record['ports'][:32] if isinstance(port, dict))
        limits.append('端口可连接或被拒绝不证明服务身份、漏洞或入侵；超时不等于设备不存在。')
    if 'reply' in record:
        fact('ICMP 响应', '收到 Echo 回复' if record['reply'] else '未收到 Echo 回复')
        limits.append('未收到 ICMP 回复不代表主机不在线，其他发现路径独立执行。')
    if 'httpStatus' in record:
        fact('HTTP 响应', record['httpStatus'])
        for name, value in record.get('headers', {}).items():
            observations.append(f'{name}：{value}')
        limits.append('响应头和 Server 字段为对端返回内容，不等于服务身份或漏洞验证。')
    if record.get('versionIntensity') is not None:
        fact('服务识别强度', record['versionIntensity'])
    if method == 'web_audit':
        fact('HTTP 请求数', record.get('requestCount'))
        observations.extend(item['title'] + '：' + item['detail'] for item in record.get('checks', []))
        limits.append('仅检查记录的页面与元数据路径，不读取或保存业务内容、Cookie 值和敏感文件原文。')
        if record.get('tlsIdentity') == 'not-validated':
            limits.append('Web 内容观察未验证 TLS 身份，证书可信状态以独立证书检查为准。')
    if method == 'service_audit':
        fact('响应协议', record.get('protocol'))
        observations.extend(item['title'] + '：' + item['detail'] for item in record.get('checks', []))
        limits.append('访问控制结论只适用于记录的元数据请求；未读取业务记录，也未验证写入或管理权限。')
    if method == 'service_fingerprint':
        services = record.get('services', [])
        fact('识别服务数', len(services))
        for svc in services[:12]:
            apps = '、'.join(svc.get('webApps', [])[:4])
            desc = f"TCP/{svc.get('port')} · {svc.get('service', 'unknown')}"
            if svc.get('product'):
                desc += f" ({svc['product']} {svc.get('version', '')})".strip()
            if apps:
                desc += f" · 组件 {apps}"
            if svc.get('title'):
                desc += f" · 标题 {svc['title']}"
            if svc.get('faviconHash') is not None:
                desc += f" · Favicon {svc['faviconHash']}"
            if svc.get('tlsCert', {}).get('commonName'):
                desc += f" · 证书 CN={svc['tlsCert']['commonName']}"
            observations.append(desc)
        limits.append('指纹与组件信息来自协议 Banner、HTTP 响应特征、Favicon 哈希与 TLS 证书元数据匹配，不等于漏洞确认。')
    if method in ('js_audit', 'service_auth_audit', 'app_exposure_audit', 'dir_audit', 'web_posture_audit', 'domain_intel'):
        if record.get('protocol'):
            fact('审计协议', record.get('protocol'))
        if record.get('endpoints'):
            fact('提取接口数', len(record['endpoints']))
        if record.get('discoveredPaths'):
            fact('发现有效路径', len(record['discoveredPaths']))
            observations.extend(f"{p['path']} (HTTP {p['httpStatus']} · {p['category']})" for p in record['discoveredPaths'][:10])
        if record.get('cdn', {}).get('detected'):
            fact('CDN / 边缘防护', record['cdn'].get('vendor'))
        observations.extend(item['title'] + '：' + item['detail'] for item in record.get('checks', []))
        limits.append('专项核查仅执行授权范围内的只读检查，不保存明文凭据，未命中不代表绝对安全。')
    if method == 'tls_certificate' and record.get('available'):
        identity = record.get('serverName') or 'IP'
        fact('证书校验', f'按 {identity} 与系统信任库验证通过' if record.get('verifiedForIp') else '未通过，需要复核')
        fact('协商协议', record.get('protocol'))
        fact('到期时间', record.get('expiresAt'))
        fact('剩余天数', record.get('daysRemaining'))
        limits.append('证书结果仅适用于本次名称和系统信任库；未进行破坏性测试。')
    if record.get('banner'):
        fact('协议声明', record['banner'])
        limits.append('Banner 为对端声明，未据此检查账号、配置或漏洞。')
    if record.get('identity'):
        for key, label in [('title', '页面标题'), ('server', 'Web 产品声明'), ('poweredBy', '技术栈声明'), ('printer-make-and-model', '打印设备型号'), ('printer-name', '打印服务名')]:
            fact(label, record['identity'].get(key))
    if 'matches' in record:
        fact('配置规则命中', len(record['matches']))
        observations.extend(str(item.get('title', '配置规则匹配')) for item in record['matches'][:8])
        limits.append('仅执行项目配置的只读规则；无匹配不代表安全或检查通过。')
    if method == 'host-health-tool':
        check = judge(record)
        status = check['status']
        fact('检查项目', check['title'])
        observations.append(check['detail'])
        limits.append(check['recommendation'])
    if method == 'local-os-inventory':
        fact('主机名称', record.get('hostname'))
        fact('操作系统', record.get('os'))
        fact('本机地址', '、'.join(record.get('addresses', [])))
        limits.append('此项只读取 Agent 部署主机信息，未主动发现其他设备。')
    if method == 'diagnostic-command':
        fact('诊断项目', record.get('name'))
        fact('退出状态', record.get('exitCode'))
        observations.extend(command_observations(record.get('output', '')))
        limits.append('只代表本次命令观察；未返回或执行失败的项目不能计为通过。')
    if method == 'exposure_review':
        fact('参考探测记录', len(record.get('inputEvidence', [])))
        limits.append('依据已有响应和服务记录复核暴露面，未执行远程主机配置审计或漏洞验证。')
    if record.get('selectedScripts'):
        fact('选择的检测脚本', '、'.join(record['selectedScripts']))
        observations.extend(item['id'] + '：' + item.get('output', '')[:1200] for item in record.get('scripts', []))
        limits.append('脚本命中是需复核的检测结果；未返回项目不算通过，未执行漏洞利用。')
    summary = record.get('reason') or ('已保存实际探测结果。' if facts or observations else '本操作没有返回可解释的检测字段。')
    return {'status': STATES.get(status, '已记录'), 'summary': summary,
            'facts': facts, 'observations': observations, 'limitations': list(dict.fromkeys(limits))}


def port_description(port):
    label = str(port.get('protocol', 'tcp')).upper() + '/' + str(port.get('port', '?'))
    state = PORT_STATES.get(port.get('status'), '状态未确认')
    identity = ' '.join(str(port[key]) for key in ('service', 'product', 'version') if port.get(key))
    return label + '：' + state + (' · 对端/工具声明 ' + identity if identity else '')


def command_observations(output):
    try:
        values = json.loads(output)
    except (ValueError, TypeError):
        return [line[:400] for line in str(output).splitlines()[:12] if line.strip()]
    rows = values if isinstance(values, list) else [values]
    labels = {'CSName': '主机', 'Caption': '系统', 'Version': '版本', 'OSArchitecture': '架构',
              'IPAddress': 'IP', 'InterfaceAlias': '网卡', 'PrefixLength': '前缀长度', 'AddressState': '地址状态',
              'DestinationPrefix': '目标网络', 'NextHop': '下一跳', 'RouteMetric': '路由优先级',
              'Protocol': '协议', 'LocalAddress': '监听地址', 'LocalPort': '端口', 'OwningProcess': '进程号',
              'Name': '配置名称', 'Enabled': '启用', 'DefaultInboundAction': '默认入站策略', 'DefaultOutboundAction': '默认出站策略',
              'ifname': '网卡', 'dst': '目标网络', 'gateway': '网关', 'dev': '接口'}
    result = []
    for row in rows[:12]:
        if isinstance(row, dict):
            parts = [f'{label}：{row[key]}' for key, label in labels.items() if key in row and not isinstance(row[key], (dict, list))]
            if parts:
                result.append(' · '.join(parts))
    return result or ['命令返回了结构化记录；请让智能体结合原始证据进一步解释。']
