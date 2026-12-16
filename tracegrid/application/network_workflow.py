"""Resumable plan execution. Every atomic output is retained before the next operation."""
from ..domain.network.plan import validate_plan, SPECS
from ..domain.network.review import review_service, service_assessment
from ..domain.assessment import assess
from ..domain.network.selections import select_units
from ..domain.network.issues import severity_of
from ..domain.evidence_view import evidence_view
from ..tools.network.registry import NetworkTools
from .operations import evidence, operation
from .network_projection import observe_hosts, inventory
from .network_projection import inventory as observed_inventory
from .network_execution import execute_unit, has_gaps
from ..domain.network.batches import discovery_scopes, scanner_units, host_units
from ..domain.network.actions import eligible_steps, DONE
from ..domain.agent_actions import ready_actions, DONE as AGENT_DONE
from ..tools.network.nse import PROFILES
from .decisions import select_step
from .network_verification import record_verification, close_unreviewed, candidate_targets


def finish_step(value, step, units):
    state = value['stepResults'][step['id']]
    if state['status'] in ('completed', 'skipped', 'partial'):
        return
    state['status'] = 'skipped' if not units or state.get('skipped', 0) == len(units) else 'partial' if state['failures'] else 'completed'
    value['processed'] += 1
    output = {'skipped': '已跳过', 'partial': '部分完成', 'completed': '已完成'}[state['status']]
    if state['status'] == 'skipped':
        output += ' · ' + (state.get('skipReason') or '无符合前置条件的目标，未执行')
    operation(value, '结束 · ' + SPECS[step['tool']][1],
              output, 'health')


def apply_replan(store, ident):
    """Stop unfinished work at an atomic boundary; keep all results and evidence."""
    def change(value):
        if not value.get('pendingReplan'):
            return
        for step in value.get('plan', {}).get('steps', []):
            state = value.setdefault('stepResults', {}).setdefault(step['id'], {})
            if state.get('status') in DONE:
                continue
            state.update(status='partial' if state.get('cursor', 0) else 'skipped',
                         reason='用户调整任务，未执行的批次交回智能体重新安排')
            value['processed'] += 1
        value['pendingReplan'] = False
        operation(value, '按新要求调整后续行动', '已保存当前批次结果，未执行的批次交回智能体重新判断。')
    store.update(ident, change)


class NetworkWorkflow:
    def __init__(self, store, assistant, active, tools=None):
        self.store, self.assistant, self.active = store, assistant, active
        self.tools = tools or NetworkTools()

    def execute(self, run_id):
        run = self.store.get(run_id)
        request = run['request']
        tools = self.tools.for_run() if hasattr(self.tools, 'for_run') else self.tools
        if hasattr(tools, 'prepare'):
            tools.prepare(request)
        capabilities = tools.capabilities()
        readiness = {item['id']: item for item in capabilities}
        if not run.get('plan'):
            source, reason = 'model', ''
            try:
                plan = validate_plan(self.assistant.plan(request, capabilities))
            except Exception:
                self.store.update(run_id, lambda value: value.update(status='paused', error='AI 规划未完成；未执行扫描工具，请恢复模型后继续。') if value['status'] == 'running' else None)
                return False
            def save(value):
                value['plan'] = {**plan, 'source': source, 'fallbackReason': reason}
                value['stepResults'] = {}
                value['total'] = len(plan['steps'])
                value['processed'] = 0
                operation(value, 'Agent 操作计划 · ' + ('模型规划' if source == 'model' else '基线回退'),
                          plan['summary'] + '\n' + reason + '\n' + '\n'.join(f"{i+1}. {SPECS[s['tool']][1]}：{s['reason']}" for i, s in enumerate(plan['steps'])))
            self.store.update(run_id, save)
        while True:
            if not self.active(run_id):
                return False
            if self.store.get(run_id).get('pendingReplan'):
                apply_replan(self.store, run_id)
            run = self.store.get(run_id)
            pending = [step for step in run['plan']['steps'] if run.get('stepResults', {}).get(step['id'], {}).get('status') not in DONE]
            autonomous = run.get('agentLoopVersion') == 3
            if not pending and not autonomous:
                break
            if run.get('agentLoop') or run.get('requireModelDecision'):
                selected = select_step(self.store, self.assistant, run_id, capabilities)
                if selected is None:
                    return False
                if autonomous and selected == AGENT_DONE:
                    break
                run = self.store.get(run_id)  # The AI may have added service checks after discovery.
                ready = (ready_actions if autonomous else eligible_steps)(run['plan'], run.get('stepResults', {}))
                step = next((step for step in ready if step['id'] == selected), None)
                if not step:
                    raise ValueError('中心选择未就绪或已完成的操作，未执行工具')
            else:
                step = pending[0]
            state = run.get('stepResults', {}).get(step['id'], {})
            if state.get('status') in ('completed', 'skipped', 'partial'):
                continue
            units = state.get('units')
            if units is None:
                assets = [asset for asset in inventory(run).values() if asset['id'] != 'agent-observer']
                tool = step['tool']
                if tool in ('neighbor_inventory', 'neighbor_refresh', 'dns_cache', 'local_discovery', 'passive_subdomain_discovery', 'domain_intel'):
                    units = [{'target': None, 'ports': []}]
                elif tool in ('nmap_discovery', 'nmap_host_probes'):
                    units = scanner_units(request['scope'], request['ports'])
                elif tool in ('naabu_discovery', 'fast_port_discovery'):
                    # 128 addresses x 8-16 ports fits bounded per-unit deadlines even at a 2 s connect timeout.
                    chunk = 16 if tool == 'fast_port_discovery' else 8
                    units = [{'target': None, 'ports': request['ports'][index:index + chunk], 'scope': scope}
                             for scope in discovery_scopes(request['scope']) for index in range(0, len(request['ports']), chunk)]
                elif tool == 'zmap_discovery':
                    units = [{'target': None, 'ports': [port], 'scope': scope} for scope in discovery_scopes(request['scope']) for port in request['ports']]
                elif tool == 'response_verify':
                    remaining = candidate_targets(assets)
                    units = [{'target': None, 'ports': request['ports'], 'targets': remaining[index:index + 32]} for index in range(0, len(remaining), 32)]
                elif tool in ('tcp_connect', 'icmp_echo', 'arp_probe', 'udp_discovery', 'dns_ptr'):
                    units = host_units(request['scope'], request.get('udpPorts', []) if tool == 'udp_discovery' else request['ports'])
                    if tool == 'udp_discovery' and not request.get('udpPorts'):
                        units = []
                    if tool == 'dns_ptr' and not request.get('reverseDns', True):
                        units = []
                elif tool in ('nmap_services', 'service_fingerprint', 'exposure_review'):
                    units = [{'target': asset['ip'], 'ports': asset.get('openPorts', [])} for asset in assets if
                             asset.get('openPorts') or tool == 'exposure_review' and asset.get('observationState') != 'candidate']
                    if not units and tool in ('nmap_services', 'service_fingerprint') and request.get('selectedTools') and request['scope'].endswith('/32') and len(request['ports']) <= 32:
                        units = [{'target': request['scope'].split('/')[0], 'ports': list(request['ports'])}]
                else:
                    web_ports = {80, 81, 443, 3000, 5000, 5001, 5601, 5984, 7001, 7002, 7443, 7474,
                                 8000, 8001, 8008, 8069, 8080, 8081, 8082, 8083, 8085, 8086, 8088,
                                 8090, 8091, 8096, 8123, 8161, 8181, 8200, 8443, 8500, 8787, 8848,
                                 8880, 8888, 8983, 9000, 9001, 9080, 9090, 9091, 9200, 9443, 9600,
                                 10000, 10250, 10255, 10443, 15672, 16010, 18080, 28017, 50070}
                    known = {'http_headers': web_ports, 'tls_certificate': {443, 465, 636, 853, 993, 995, 2376, 6380, 8443, 9443, 10443},
                             'ssh_banner': {22}, 'nuclei_baseline': web_ports}
                    known['device_identity'] = web_ports | {631}
                    known['nuclei_checks'] = known['http_headers']
                    known['web_audit'] = known['http_headers']
                    known['js_audit'] = known['http_headers']
                    known['app_exposure_audit'] = known['http_headers']
                    known['dir_audit'] = known['http_headers']
                    known['web_posture_audit'] = known['http_headers']
                    known['service_audit'] = {2375, 2376, 6379, 6380, 11211, 9200, 27017, 27018, 27019}
                    known['service_auth_audit'] = {21, 22, 23, 139, 161, 445, 1433, 1521, 2181, 3306, 3389, 5432, 5900, 5901, 5985, 5986, 6379, 6380, 11211, 27017}
                    # Default-credential verification covers FTP, Redis and HTTP Basic only.
                    post_auth_ports = {21, 6379, 6380} | web_ports
                    known['credential_audit'] = post_auth_ports
                    known.update({name: profile[0] for name, profile in PROFILES.items()})
                    protocol = {'http_headers': 'http', 'web_audit': 'http', 'js_audit': 'http',
                                'app_exposure_audit': 'http', 'dir_audit': 'http', 'web_posture_audit': 'http',
                                'tls_certificate': 'ssl', 'ssh_banner': 'ssh',
                                'nmap_ssh_audit': 'ssh', 'nuclei_baseline': 'http', 'nuclei_checks': 'http', 'device_identity': 'http'}.get(tool)
                    units = [{'target': asset['ip'], 'ports': [port]} for asset in assets for port in asset.get('openPorts', []) if port in known[tool] or protocol and any(service.startswith(f'TCP/{port} · ') and protocol in service.lower() for service in asset.get('services', []))]
                    if not units and request['scope'].endswith('/32') and request.get('selectedTools') and len(request['ports']) <= 32:
                        target_ip = request['scope'].split('/')[0]
                        matched_ports = [port for port in request['ports'] if port in known.get(tool, set())]
                        if matched_ports:
                            units = [{'target': target_ip, 'ports': [port]} for port in matched_ports]
                    if not units and request.get('scheme') and request['scope'].endswith('/32') and tool in ('http_headers', 'web_audit', 'tls_certificate', 'device_identity', 'js_audit', 'app_exposure_audit', 'dir_audit', 'web_posture_audit'):
                        url_port = request.get('urlPort') or (443 if request['scheme'] == 'https' else 80)
                        if url_port in request['ports'] and (tool != 'tls_certificate' or request['scheme'] == 'https'):
                            units = [{'target': request['scope'].split('/')[0], 'ports': [url_port]}]
                    if tool == 'service_audit':
                        units = [{'target': asset['ip'], 'ports': [port]} for asset in assets for port in asset.get('openPorts', [])
                                 if port in known[tool] or any(service.startswith(f'TCP/{port} · ') and any(name in service.lower()
                                     for name in ('redis', 'memcached', 'elastic', 'opensearch', 'docker', 'mongo')) for service in asset.get('services', []))]
                    if tool == 'service_auth_audit':
                        units = [{'target': asset['ip'], 'ports': [port]} for asset in assets for port in asset.get('openPorts', [])
                                 if port in known[tool] or any(service.startswith(f'TCP/{port} · ') and any(name in service.lower()
                                     for name in ('redis', 'memcached', 'mongo', 'zookeeper', 'ftp', 'telnet', 'vnc', 'ssh', 'smb', 'rdp', 'winrm', 'mysql', 'postgres', 'mssql', 'oracle', 'snmp')) for service in asset.get('services', []))]
                    if tool == 'credential_audit':
                        # Only services the verifier can actually speak to; an empty unit list is a
                        # recorded skip, never a fabricated attempt against an unrelated port.
                        units = [{'target': asset['ip'], 'ports': [port]} for asset in assets for port in asset.get('openPorts', [])
                                 if port in post_auth_ports or any(service.startswith(f'TCP/{port} · ') and (
                                     'redis' in service.lower() or 'ftp' in service.lower() or 'http' in service.lower())
                                     for service in asset.get('services', []))]
                if SPECS[tool][0] in ('服务识别', '服务体检'):
                    if autonomous and step.get('targets'):
                        # The model may probe an explicit endpoint directly; TCP discovery is not mandatory.
                        from ipaddress import ip_address, ip_network
                        from ..domain.network.selections import validate_selections
                        selections = validate_selections(step['targets'])
                        if any(ip_address(item['target']) not in ip_network(request['scope']) or item['port'] not in request['ports'] for item in selections):
                            raise ValueError('智能体选择的端点超出任务范围')
                        if any(item['templateIds'] for item in selections) and tool not in ('nuclei_checks', 'app_exposure_audit'):
                            raise ValueError('此工具不接受模板参数')
                        units = [{'target': item['target'], 'ports': [item['port']], 'templateIds': item['templateIds']} for item in selections]
                    else:
                        units = select_units(units, step.get('targets', []), tool)
                    for unit in units:
                        asset = next((a for a in assets if a['ip'] == unit['target']), {})
                        port = unit['ports'][0] if unit['ports'] else 0
                        secure = port in (443, 8443) or any(s.startswith(f'TCP/{port} · ') and ('ssl' in s.lower() or 'https' in s.lower()) for s in asset.get('services', []))
                        primary = request.get('scheme') if 'urlPort' not in request or request['urlPort'] == port else None
                        unit['scheme'] = primary or ('https' if secure or port in (2376, 6380, 9443, 10443) else 'http')
                        unit['service'] = ' '.join(s for s in asset.get('services', []) if s == f'TCP/{port}' or s.startswith(f'TCP/{port} · '))
                if tool == 'dns_cache' and not request.get('reverseDns', True):
                    units = []
                capability = readiness.get(tool)
                if capability and not capability['available']:
                    units = [{'target': None, 'ports': [], 'unavailable': capability.get('reason') or '当前平台未提供此工具；未执行'}]
                    if tool == 'response_verify':
                        units = [{**units[0], 'targets': remaining}] if remaining else []
                def start(value):
                    value['stepResults'][step['id']] = {'status': 'running', 'units': units, 'cursor': 0, 'failures': 0}
                    value['phase'] = 'collecting'
                    value['progress'] = {'tool': tool, 'label': SPECS[tool][1], 'completed': 0, 'total': len(units), 'scope': request['scope']}
                    operation(value, '开始 · ' + SPECS[tool][1], step['reason'], stage='health' if SPECS[tool][0] in ('服务体检', '风险分析') else 'topology')
                    # An empty service list is a skipped check, never a running 0/0 batch.
                    if not units:
                        finish_step(value, step, units)
                self.store.update(run_id, start)
            state = self.store.get(run_id)['stepResults'][step['id']]
            if state['status'] == 'skipped':
                continue
            for index in range(state['cursor'], len(units)):
                if not self.active(run_id):
                    return False
                if self.store.get(run_id).get('pendingReplan'):
                    apply_replan(self.store, run_id)
                    break
                unit = units[index]
                if 'unavailable' in unit:
                    result = {'available': False, 'status': 'skipped', 'reason': unit['unavailable'], 'hosts': []}
                elif step['tool'] == 'exposure_review':
                    current = self.store.get(run_id)
                    result = {'available': True, 'status': 'completed', 'target': unit['target'],
                              'inputEvidence': [item['id'] for item in current['evidence'] if item['record'].get('target') == unit['target'] or any(host.get('ip') == unit['target'] for host in item['record'].get('hosts', []))]}
                else:
                    try:
                        result = execute_unit(tools, step['tool'], request, unit)
                    except Exception:
                        result = {'available': False, 'status': 'unknown', 'reason': '原子操作执行失败；保留已有记录'}
                def save_unit(value):
                    tool = step['tool']
                    ref = evidence(value, tool, result)
                    operation(value, SPECS[tool][1] + (' · ' + unit['target'] if unit['target'] else ''),
                              evidence_view(tool, result)['summary'], 'health' if SPECS[tool][0] in ('服务体检', '风险分析') else 'topology', evidence=ref)
                    observe_hosts(value, tool, result, ref)
                    if tool == 'response_verify':
                        record_verification(value, result, ref, unit.get('targets', []))
                    service_result = (tool in ('http_headers', 'web_audit', 'service_audit', 'tls_certificate', 'ssh_banner', 'nuclei_baseline', 'nuclei_checks',
                                               'js_audit', 'service_auth_audit', 'app_exposure_audit', 'web_posture_audit', 'credential_audit') or tool in PROFILES and tool != 'nmap_smb_identity') and unit['target'] and unit['ports']
                    if service_result:
                        normalized = {**result, 'target': unit['target'], 'port': unit['ports'][0]}
                        check = review_service(tool, normalized, ref)
                        checks = value.setdefault('serviceChecks', {}).setdefault(unit['target'], [])
                        # Rechecks replace the displayed verdict; all original evidence remains append-only.
                        checks[:] = [item for item in checks if item['id'] != check['id']]
                        checks.append(check)
                    if tool == 'exposure_review' or service_result:
                        asset = next((a for a in inventory(value).values() if a['ip'] == unit['target']), None)
                        if asset:
                            self._assessment(value, asset, ref)
                    progress = value['stepResults'][step['id']]
                    progress['cursor'] = index + 1
                    if result.get('status') == 'skipped':
                        progress['skipped'] = progress.get('skipped', 0) + 1
                        progress['skipReason'] = result.get('reason') or '当前检查不支持，未执行'
                    value['progress'] = {'tool': tool, 'label': SPECS[tool][1], 'completed': index + 1, 'total': len(units), 'scope': request['scope']}
                    if has_gaps(result):
                        progress['failures'] += 1
                self.store.update(run_id, save_unit)
            self.store.update(run_id, lambda value: finish_step(value, step, units))
        def finish(value):
            value.update(verificationIncomplete=bool(close_unreviewed(value)), analysisDone=True)
        self.store.update(run_id, finish)
        return True

    @staticmethod
    def _assessment(value, asset, ref):
        assessment = assess(asset, ref)
        checks = value.get('serviceChecks', {}).get(asset['ip'], [])
        if checks:
            baseline = service_assessment(asset, checks)
            assessment.update(coverage=baseline['coverage'], checks=baseline['checks'], summary=baseline['summary'],
                              findings=assessment['findings'] + baseline['findings'], severity=severity_of(assessment['findings'] + baseline['findings']))
        assessment['identity'] = asset.get('identity')
        operation(value, '网络体检汇总 · ' + asset['ip'], assessment['summary'], 'health', assessment=assessment, evidence=ref,
                  change={'patch': {'id': asset['id'], 'risk': bool(assessment['findings'])}})
