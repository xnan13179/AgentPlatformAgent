"""Outbound worker: durable assignments, replayable snapshots and local scope enforcement."""
import ipaddress
import threading
import time
import uuid
from pathlib import Path
from ..application.operations import evidence, operation
from ..domain.scope import validate_request
from ..domain.network.plan import validate_plan
from ..domain.host_plan import validate_host_plan
from ..domain.agent_actions import validate_action_plan, DONE as AGENT_DONE
from ..tools.host_actions import HostActions
from ..domain.run_state import retryable
from ..domain.network.scopes import interface_scopes, contains_scope
from ..storage.runs import RunStore
from ..tools.interfaces import local_interfaces
from ..tools.network.registry import capabilities
from ..tools.system_commands import execute_command, execution_identity
from .transport import CenterTransport
from .planner import executor_runtime, CenterPlan


NoModel = CenterPlan  # Compatibility name for injected collector tests.


class Collector:
    def __init__(self, settings, transport=None, runtime=None, describe=None):
        self.settings = settings
        settings.validate()
        self.transport = transport or CenterTransport(settings)
        self.store = runtime.store if runtime else RunStore(settings.data_dir)
        self.runtime = runtime or executor_runtime(self.store, choose_step=self._choose_step)
        if isinstance(self.runtime.assistant, CenterPlan) and self.runtime.assistant.chooser is None:
            self.runtime.assistant.chooser = self._choose_step
        self.describe = describe or (lambda: {'version': '0.5.0', 'agentLoopVersion': 3, 'network': local_interfaces(),
                                              'networkTools': capabilities(), 'hostTools': HostActions().capabilities(), 'execution': execution_identity()})
        self.read_network = (lambda: describe().get('network', {})) if describe else local_interfaces
        self.pending = RunStore(Path(settings.data_dir).parent / (Path(settings.data_dir).name + '-dispatch'))
        self.describe_cache = None
        self.network_checked_at = 0
        self.ticks = 0

    def _validate(self, assignment):
        if assignment.get('protocolVersion') != 1:
            raise ValueError('中心执行协议版本不兼容')
        if assignment.get('agentId') != self.settings.agent_id:
            raise ValueError('派发给其他采集点的任务')
        if str(uuid.UUID(assignment['id'])) != assignment['id']:
            raise ValueError('任务 ID 无效')
        request = assignment['executionRequest']
        mode = request['mode']
        check = {**request, 'approved': True}
        if mode == 'diagnostic':
            check['mode'] = 'local'
            check.pop('commandId', None)
        normalized = validate_request(check)
        if mode == 'diagnostic':
            normalized.update(mode=mode, commandId=request['commandId'])
            if request['commandId'] not in ('host_identity', 'network_interfaces', 'routing_table', 'listening_ports', 'firewall_status'):
                raise ValueError('未注册的诊断命令')
        if normalized != request or request['analyze'] or request['requestId'] != assignment['id']:
            raise ValueError('任务参数必须规范化且禁止在采集端调用模型')
        if mode == 'network' or mode == 'local' and assignment.get('agentLoop'):
            plan = assignment.get('plan') or {}
            raw_plan = {key: plan[key] for key in ('summary', 'steps')}
            if assignment.get('agentLoopVersion') == 3:
                validate_action_plan(raw_plan, mode, allow_credentials=bool(request.get('credentialAudit')))
            else:
                (validate_host_plan if mode == 'local' else validate_plan)(raw_plan)
            if plan.get('source') not in ('model', 'user'):
                raise ValueError('采集端只接受模型或用户显式指定的计划；不会运行基线回退')

    def _accept(self, assignment):
        self._validate(assignment)
        ident = assignment['id']
        try:
            delivery = self.pending.get(ident)
            if delivery['assignment']['leaseToken'] != assignment['leaseToken']:
                raise ValueError('租约身份变化，保留已有证据并停止')
        except KeyError:
            delivery = {'id': ident, 'status': 'stored', 'revision': 1, 'request': {'requestId': ident},
                        'assignment': assignment, 'ackedRevision': 0, 'commandVersion': -1}
            self.pending.create(delivery)
        try:
            run = self.store.get(ident)
            return run
        except KeyError:
            request = assignment['executionRequest']
            run = {'id': ident, 'revision': 1, 'status': 'paused', 'phase': 'collecting', 'createdAt': '',
                   'request': request, 'operations': [], 'evidence': [], 'processed': 0, 'total': 0,
                   'analysisDone': False, 'summary': '', 'error': '', 'agentLoop': assignment.get('agentLoop', False),
                   'agentLoopVersion': assignment.get('agentLoopVersion', 2)}
            if request['mode'] in ('local', 'diagnostic'):
                run['total'] = 1
            elif request['mode'] == 'tcp':
                run['total'] = len(list(ipaddress.ip_network(request['scope']).hosts()))
            if assignment.get('plan'):
                run.update(plan=assignment['plan'], stepResults={}, total=len(assignment['plan']['steps']))
            self.store.create(run)
            return run

    def _choose_step(self, ident):
        delivery = self.pending.get(ident)
        run = self.store.get(ident)
        if run['status'] != 'running':
            return None
        try:
            while self.store.get(ident)['status'] == 'running':
                if self.store.get(ident).get('pendingReplan'):
                    from ..application.network_workflow import apply_replan
                    apply_replan(self.store, ident)
                decision = self.transport.request('runs/' + ident + '/decision', {
                    'leaseToken': delivery['assignment']['leaseToken'], 'snapshot': self.store.get(ident),
                    'async': run.get('agentLoopVersion') == 3},
                    timeout=210)
                if decision.get('replanRequired') and decision.get('plan'):
                    proposed = decision['plan']
                    validate_action_plan({key: proposed[key] for key in ('summary', 'steps')}, run['request']['mode'])
                    current = self.store.get(ident)
                    if any(step not in proposed['steps'] for step in current['plan']['steps']
                           if current.get('stepResults', {}).get(step['id'], {}).get('status')):
                        raise ValueError('新要求不能删除已执行动作或证据')
                    self.store.update(ident, lambda value: value.update(plan=proposed, total=len(proposed['steps']), pendingReplan=True))
                    continue
                if self.store.get(ident).get('pendingReplan'):
                    continue  # Publish the new boundary before accepting an older decision.
                if not decision.get('pending'):
                    break
                time.sleep(1)
            else:
                return None
        except Exception:
            # Decision transport outage must not drop evidence or spin an unbounded relaunch loop.
            self.store.update(ident, lambda value: value.update(status='paused', error='中心决策暂不可用；已有证据保留，连接恢复后继续。') if value['status'] == 'running' else None)
            return None
        run = self.store.get(ident)
        if decision.get('deferred'):
            self.store.update(ident, lambda value: value.update(status='paused', error=decision.get('reason', ''),
                                                               blockedBy=decision.get('blockedBy', '')) if value['status'] == 'running' else None)
            return None
        if decision.get('done'):
            if run.get('agentLoopVersion') == 3 and decision.get('source') in ('model', 'user'):
                if any(state.get('status') not in ('completed', 'partial', 'skipped') for state in run.get('stepResults', {}).values()):
                    raise ValueError('智能体返回结束时仍有未完成动作')
                def finish(value):
                    value['agentFinished'] = True
                    prefix = '用户自选 · 结束检查' if decision.get('source') == 'user' else 'AI 判断 · 结束检查'
                    item = operation(value, prefix, decision.get('reason', '已完成本轮目标'))
                    item['source'] = '控制中心 · 用户自选执行' if decision.get('source') == 'user' else '控制中心 · AI 工具决策'
                self.store.update(ident, finish)
                return AGENT_DONE
            raise ValueError('中心返回完成但本地仍有待执行操作；保留证据并停止')
        if self.store.get(ident)['status'] != 'running':
            return None
        if decision.get('source') not in ('model', 'user'):
            self.store.update(ident, lambda value: value.update(status='paused', error='中心未返回有效决策；未执行工具。'))
            return None
        if decision.get('plan'):
            proposed = decision['plan']
            raw_plan = {key: proposed[key] for key in ('summary', 'steps')}
            if run.get('agentLoopVersion') == 3:
                validate_action_plan(raw_plan, run['request']['mode'])
            else:
                validator = validate_host_plan if run['request']['mode'] == 'local' else validate_plan
                validator(raw_plan)
            for step in run['plan']['steps']:
                if run.get('stepResults', {}).get(step['id'], {}).get('status') and step not in proposed['steps']:
                    raise ValueError('新计划不可删除或更改已执行操作')
            self.store.update(ident, lambda value: value.update(plan=proposed, total=len(proposed['steps'])))
        def save(value):
            decisions = value.setdefault('decisions', [])
            if not any(item.get('checkpoint') == decision['checkpoint'] for item in decisions):
                decisions.append(decision)
                name = next(step['tool'] for step in value['plan']['steps'] if step['id'] == decision['stepId'])
                from ..domain.network.plan import SPECS
                host_names = {item['id']: item['name'] for item in self.runtime.host.tools.capabilities()}
                label = SPECS.get(name, ('主机体检', host_names.get(name, name)))[1]
                manual = decision.get('source') == 'user'
                item = operation(value, ('用户指定 · ' if manual else 'AI 决策 · ') + label, decision['reason'])
                item['source'] = '控制中心 · 用户自选执行' if manual else '控制中心 · AI 工具决策'
        self.store.update(ident, save)
        return decision['stepId']

    def _control(self, assignment):
        ident = assignment['id']
        run = self.store.get(ident)
        delivery = self.pending.get(ident)
        desired = assignment['desiredStatus']
        steering = assignment.get('steeringVersion') or 0
        if steering > delivery.get('steeringVersion', 0):
            def replan(value):
                if value.get('agentLoopVersion') == 3:
                    value.update(pendingReplan=True, steeringVersion=steering)
            self.store.update(ident, replan)
            self.pending.update(ident, lambda value: value.update(steeringVersion=steering))
        if assignment['commandVersion'] <= delivery['commandVersion'] and not delivery.get('recovered'):
            # After process restart RunStore pauses unfinished work; continue only with center permission.
            if run['status'] != 'paused' or desired != 'running':
                return
        starting = desired == 'running' and (run['status'] == 'paused' or retryable(run))
        if starting and run['request']['mode'] in ('network', 'tcp') and not run['request'].get('external'):
            current_network = self.read_network()
            current_scopes = interface_scopes(current_network)
            if not contains_scope(current_scopes, run['request']['scope']):
                def reject(value):
                    ref = evidence(value, 'agent-network-preflight', {'network': current_network,
                        'requestedScope': value['request']['scope'], 'status': 'rejected'})
                    message = '任务范围不在 Agent 当前网络中，请刷新网段后新建任务。未启动新的扫描工具；已有证据保留。'
                    operation(value, '网络环境已变化 · 未执行扫描', message, evidence=ref)
                    value.update(status='failed', phase='finished', error=message, summary=message)
                self.store.update(ident, reject)
                self.pending.update(ident, lambda value: value.update(status='stored', commandVersion=assignment['commandVersion']))
                return
        if desired == 'running' and retryable(run):
            self.pending.update(ident, lambda value: value.update(status='stored'))
            self.runtime.command(ident, 'resume')
        elif run['status'] not in ('completed', 'partial', 'cancelled', 'failed'):
            if desired == 'running' and run['status'] != 'running':
                self.store.update(ident, lambda value: value.update(status='running', error='', blockedBy=''))
                if run['request']['mode'] == 'diagnostic':
                    worker = threading.Thread(target=self._diagnose, args=(ident,), daemon=True)
                    self.runtime.workers[ident] = worker
                    worker.start()
                else:
                    self.runtime._launch(ident)
            elif desired == 'paused' and run['status'] == 'running':
                self.runtime.command(ident, 'pause')
            elif desired == 'cancelled':
                self.runtime.command(ident, 'cancel')
        self.pending.update(ident, lambda value: value.update(commandVersion=assignment['commandVersion']))

    def _diagnose(self, ident):
        try:
            record = execute_command(self.store.get(ident)['request']['commandId'])
            def save(value):
                ref = evidence(value, 'diagnostic-command', record)
                operation(value, '系统诊断 · ' + record['name'], record.get('output') or record.get('reason', ''), evidence=ref)
                state = 'completed' if record['status'] == 'completed' else 'partial'
                value.update(status=value['status'] if value['status'] == 'cancelled' else state, phase='finished',
                             processed=1, total=1, summary='本机诊断：' + record['status'] + '；原始输出已保存，非整机安全结论。')
            self.store.update(ident, save)
        except Exception as error:
            self.store.update(ident, lambda value: value.update(status='failed', phase='finished',
                              error='诊断命令执行中断（' + type(error).__name__ + '）；已有证据保留。'))
        finally:
            self.runtime.workers.pop(ident, None)

    def _report(self, delivery):
        ident = delivery['id']
        run = self.store.get(ident)
        worker = self.runtime.workers.get(ident)
        if run['status'] in ('completed', 'partial', 'cancelled', 'failed') and worker and worker.is_alive():
            return  # Cancellation retains the last in-flight atomic result before the terminal snapshot.
        reply = self.transport.request('runs/' + ident + '/report', {'leaseToken': delivery['assignment']['leaseToken'], 'snapshot': run})
        self.pending.update(ident, lambda value: value.update(ackedRevision=reply['ackRevision'],
            status='acknowledged' if run['status'] in ('completed', 'partial', 'cancelled', 'failed') else 'stored'))
        assignment = {**delivery['assignment'], 'desiredStatus': reply['desiredStatus'], 'commandVersion': reply['commandVersion'],
                      'steeringVersion': reply.get('steeringVersion', 0)}
        self._control(assignment)

    def tick(self):
        # Refresh OS/network capabilities periodically; no actual remote probes occur here.
        if self.describe_cache is None or self.ticks % 15 == 0:
            self.describe_cache = self.describe()
            self.network_checked_at = time.monotonic()
        elif time.monotonic() - self.network_checked_at >= 10:
            self.describe_cache['network'] = self.read_network()
            self.network_checked_at = time.monotonic()
        self.transport.request('heartbeat', {**self.describe_cache, 'protocolVersion': 1, 'parallelTasks': True})
        self.ticks += 1
        deliveries = list(self.pending.runs.values())
        for delivery in deliveries:
            if delivery['status'] != 'acknowledged':
                try:
                    self._report(self.pending.get(delivery['id']))
                except Exception as error:
                    print('Task sync deferred (' + type(error).__name__ + '); other tasks continue.', flush=True)
        known = {delivery['id'] for delivery in self.pending.runs.values() if delivery['status'] != 'acknowledged'}
        while True:
            assignment = self.transport.request('claim', {'knownRunIds': sorted(known)})['assignment']
            if not assignment or assignment['id'] in known:
                break  # An older center can keep returning the first lease; never spin on it.
            self._accept(assignment)
            known.add(assignment['id'])
            self._control(assignment)
            self._report(self.pending.get(assignment['id']))

    def serve(self, stopped):
        while not stopped.is_set():
            try:
                self.tick()
            except Exception as error:
                print('Center sync deferred (' + type(error).__name__ + '); local evidence retained.', flush=True)
            stopped.wait(self.settings.interval)
