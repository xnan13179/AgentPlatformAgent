"""Model-authorized local audit. No blanket health collection in this workflow."""
from ..domain.host_plan import validate_host_plan
from ..domain.network.actions import eligible_steps, DONE
from ..domain.agent_actions import validate_action_plan, ready_actions, DONE as AGENT_DONE
from ..domain.health import judge, health_assessment
from ..tools.host_actions import HostActions
from .operations import operation, evidence, node
from .decisions import select_step
from .network_workflow import apply_replan


class HostWorkflow:
    def __init__(self, store, assistant, active, tools=None):
        self.store, self.assistant, self.active = store, assistant, active
        self.tools = tools or HostActions()

    def execute(self, ident):
        if not self.store.get(ident).get('plan'):
            try:
                plan = validate_host_plan(self.assistant.plan(self.store.get(ident)['request'], self.tools.capabilities()))
            except Exception:
                self.store.update(ident, lambda value: value.update(status='paused', error='AI 主机规划未完成；未执行主机检查。') if value['status'] == 'running' else None)
                return False
            self.store.update(ident, lambda value: value.update(plan={**plan, 'source': 'model'}, stepResults={}, total=len(plan['steps'])))
        while self.active(ident):
            if self.store.get(ident).get('pendingReplan'):
                apply_replan(self.store, ident)
            run = self.store.get(ident)
            autonomous = run.get('agentLoopVersion') == 3
            raw_plan = {key: run['plan'][key] for key in ('summary', 'steps')}
            if autonomous:
                validate_action_plan(raw_plan, 'local')
            else:
                validate_host_plan(raw_plan)
            if not autonomous and all(run.get('stepResults', {}).get(step['id'], {}).get('status') in DONE for step in run['plan']['steps']):
                self.store.update(ident, lambda value: value.update(analysisDone=True, healthDone=True))
                return True
            selected = select_step(self.store, self.assistant, ident, self.tools.capabilities())
            if selected is None:
                return False
            if autonomous and selected == AGENT_DONE:
                self.store.update(ident, lambda value: value.update(analysisDone=True, healthDone=True))
                return True
            run = self.store.get(ident)
            step = next((step for step in (ready_actions if autonomous else eligible_steps)(run['plan'], run.get('stepResults', {})) if step['id'] == selected), None)
            if step is None:
                raise ValueError('中心选择了未就绪的主机检查')
            if not self.active(ident):
                return False
            tool = step['tool']
            if tool == 'host_review':
                record = {'available': True, 'status': 'completed', 'inputEvidence': [item['id'] for item in run['evidence']]}
            else:
                try:
                    record = self.tools.execute(tool, run['request'])
                except Exception:
                    record = {'check': tool, 'available': False, 'reason': '主机检查未取得有效输出，保留其他检查结果'}
            def save(value):
                ref = evidence(value, tool, record)
                if tool == 'local_inventory' and record.get('addresses'):
                    for address in record['addresses']:
                        operation(value, '登记部署主机 ' + address, record.get('os', ''),
                                  evidence=ref, change={'node': node(address, record.get('hostname'))})
                elif tool == 'host_review':
                    checks = value.get('hostChecks', [])
                    assets = [op['change']['node'] for op in value['operations'] if op['change'].get('node')]
                    if assets:
                        assessment = health_assessment(assets[0], checks)
                        assessment['summary'] += '仅覆盖模型本次选择且实际执行的检查；未选择项目未检查。'
                        operation(value, '主机体检证据汇总', assessment['summary'], 'health', evidence=ref, assessment=assessment,
                                  change={'patch': {'id': assets[0]['id'], 'risk': bool(assessment['findings'])}})
                elif tool != 'local_inventory':
                    check = {**judge(record), 'evidence': ref}
                    value.setdefault('hostChecks', []).append(check)
                    operation(value, check['title'] + ' · ' + check['status'], check['detail'] + '\n' + check['recommendation'], 'health', evidence=ref)
                value['stepResults'][step['id']] = {'status': 'completed' if record.get('available', bool(record.get('addresses'))) else 'skipped'}
                value['processed'] += 1
            self.store.update(ident, save)
        return False
