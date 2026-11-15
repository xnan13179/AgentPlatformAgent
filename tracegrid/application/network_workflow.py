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


class NetworkWorkflow:
    def __init__(self, store, assistant, active, tools=None):
        self.store, self.assistant, self.active = store, assistant, active
        self.tools = tools or NetworkTools()

    def execute(self, run_id):
        run = self.store.get(run_id)
        request = run['request']
        if hasattr(self.tools, 'prepare'):
            self.tools.prepare(request)
        capabilities = self.tools.capabilities()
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
            run = self.store.get(run_id)
            pending = [step for step in run['plan']['steps'] if run.get('stepResults', {}).get(step['id'], {}).get('status') not in DONE]
            if not pending:
                break
            if run.get('agentLoop') or run.get('requireModelDecision'):
                selected = select_step(self.store, self.assistant, run_id, capabilities)
                if selected is None:
                    return False
                run = self.store.get(run_id)  # The AI may have added service checks after discovery.
                ready = eligible_steps(run['plan'], run.get('stepResults', {}))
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
                if tool in ('neighbor_inventory', 'neighbor_refresh', 'dns_cache', 'local_discovery'):
                    units = [{'target': None, 'ports': []}]
                elif tool in ('nmap_discovery', 'nmap_host_probes'):
                    units = scanner_units(request['scope'])
                elif tool == 'naabu_discovery':
                    units = [{'target': None, 'ports': [], 'scope': scope} for scope in discovery_scopes(request['scope'])]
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
                elif tool in ('nmap_services', 'exposure_review'):
                    units = [{'target': asset['ip'], 'ports': asset.get('openPorts', [])} for asset in assets if
                             asset.get('openPorts') or tool == 'exposure_review' and asset.get('observationState') != 'candidate']
                else:
                    known = {'http_headers': {80, 443, 8000, 8080, 8081, 8443, 8888}, 'tls_certificate': {443, 465, 636, 853, 993, 995, 8443}, 'ssh_banner': {22}, 'nuclei_baseline': {80, 443, 8000, 8080, 8081, 8443, 8888}}
                    known['device_identity'] = {80, 443, 631, 8000, 8080, 8081, 8443, 8888}
                    known['nuclei_checks'] = known['http_headers']
                    known.update({name: profile[0] for name, profile in PROFILES.items()})
                    protocol = {'http_headers': 'http', 'tls_certificate': 'ssl', 'ssh_banner': 'ssh', 'nuclei_baseline': 'http', 'nuclei_checks': 'http', 'device_identity': 'http'}.get(tool)
                    units = [{'target': asset['ip'], 'ports': [port]} for asset in assets for port in asset.get('openPorts', []) if port in known[tool] or protocol and any(service.startswith(f'TCP/{port} · ') and protocol in service.lower() for service in asset.get('services', []))]
                if SPECS[tool][0] in ('服务识别', '服务体检'):
                    units = select_units(units, step.get('targets', []), tool)
                    for unit in units:
                        asset = next(a for a in assets if a['ip'] == unit['target'])
                        port = unit['ports'][0] if unit['ports'] else 0
                        secure = port in (443, 8443) or any(s.startswith(f'TCP/{port} · ') and ('ssl' in s.lower() or 'https' in s.lower()) for s in asset.get('services', []))
                        unit['scheme'] = 'https' if secure else 'http'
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
                unit = units[index]
                if 'unavailable' in unit:
                    result = {'available': False, 'status': 'skipped', 'reason': unit['unavailable'], 'hosts': []}
                elif step['tool'] == 'exposure_review':
                    current = self.store.get(run_id)
                    result = {'available': True, 'status': 'completed', 'target': unit['target'],
                              'inputEvidence': [item['id'] for item in current['evidence'] if item['record'].get('target') == unit['target'] or any(host.get('ip') == unit['target'] for host in item['record'].get('hosts', []))]}
                else:
                    try:
                        result = execute_unit(self.tools, step['tool'], request, unit)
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
                    if (tool in ('http_headers', 'tls_certificate', 'ssh_banner', 'nuclei_baseline', 'nuclei_checks') or tool in PROFILES and tool != 'nmap_smb_identity') and unit['target'] and unit['ports']:
                        normalized = {**result, 'target': unit['target'], 'port': unit['ports'][0]}
                        value.setdefault('serviceChecks', {}).setdefault(unit['target'], []).append(review_service(tool, normalized, ref))
                    if tool == 'exposure_review':
                        asset = next(a for a in inventory(value).values() if a['ip'] == unit['target'])
                        assessment = assess(asset, ref)
                        checks = value.get('serviceChecks', {}).get(asset['ip'], [])
                        if checks:
                            baseline = service_assessment(asset, checks)
                            assessment.update(coverage=baseline['coverage'], checks=checks, summary=baseline['summary'],
                                              findings=assessment['findings'] + baseline['findings'], severity=severity_of(assessment['findings'] + baseline['findings']))
                        assessment['identity'] = asset.get('identity')
                        operation(value, '网络体检汇总 · ' + asset['ip'], assessment['summary'], 'health', assessment=assessment, evidence=ref,
                                  change={'patch': {'id': asset['id'], 'risk': bool(assessment['findings'])}})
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
