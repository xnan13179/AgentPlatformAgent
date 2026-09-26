"""Durable, independently retryable read-only inventory steps."""
from copy import deepcopy
import platform
from uuid import uuid4
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from . import engine as workflow
from .collection import allowed_networks
from .windows_inventory import STAGES, preview_inventory, inventory_plan, read_windows_stage, normalize_stage, InventoryReadError
from ipaddress import IPv4Address


class InventoryStore:
    @staticmethod
    def inventory_view(db, identifier):
        from .store import InventoryRun
        row = db.get(InventoryRun, identifier)
        if not row:
            return None
        data = row.payload
        return {key: data[key] for key in ['status', 'targets', 'executionPoint', 'steps']} | {'agentId': data.get('agentId'),
            'processed': sum(s['status'] in ['completed', 'failed'] for s in data['steps']),
            'total': len(data['steps']), 'activeStep': data['lease']['step'] if data.get('lease') else None}

    def create_inventory(self, body, networks=None):
        from .store import Run, InventoryRun, fingerprint, Conflict
        identifier, at = str(body.requestId), self.clock()
        digest = fingerprint({'executor': 'windows-local', **body.model_dump(mode='json')})
        try:
            with self.sessions.begin() as db:
                existing = db.get(Run, identifier)
                if existing:
                    if existing.fingerprint != digest:
                        raise Conflict('同一 requestId 已提交不同任务')
                else:
                    checked = preview_inventory(body, networks)
                    plan = inventory_plan(identifier, checked['targets'], at)
                    workflow.record(plan, 'inventory.started', checked['executionPoint'] + '：只读采集已排队，按步骤保存；不调用外部模型。', at)
                    db.add(Run(id=identifier, conversation_id=str(body.conversationId), title=body.title,
                               version=1, status='running', payload=plan, fingerprint=digest, last_tick=at, created_at=at))
                    db.add(InventoryRun(id=identifier, payload={**checked, 'status': 'running', 'lease': None, 'interfaces': [],
                        'steps': [{'id': key, 'title': title, 'status': 'pending', 'attempts': 0, 'observedAt': None,
                                   'records': [], 'omitted': 0, 'notes': [], 'error': ''} for key, title in STAGES]}))
                    self.append_events(db, identifier, plan['events'])
        except IntegrityError:
            raise Conflict('任务被同时提交，请使用原 requestId 重试') from None
        return self.get(identifier)

    @staticmethod
    def inventory_plan_state(plan, data):
        for step in data['steps']:
            target = next(s for s in plan['steps'] if s['id'] == step['id'])
            target.update(status=step['status'], reason=step['error'] or '；'.join(step['notes']))
        if data['status'] != 'cancelled' and all(s['status'] in ['completed', 'failed'] for s in data['steps']):
            data['status'] = 'partial' if any(s['status'] == 'failed' or not s['records'] for s in data['steps']) else 'completed'
            plan['status'] = 'completed'
            plan['steps'][-1].update(status='completed', reason='按步保存的网络记录已汇总；缺口与失败请逐项查看。')

    def inventory_control(self, db, run, body, at):
        from .store import InventoryRun
        row = db.get(InventoryRun, run.id)
        data, plan = deepcopy(row.payload), deepcopy(run.payload)
        if body.action == 'pause' and data['status'] == 'running':
            data['status'] = plan['status'] = 'paused'
            text = '已暂停；当前只读步骤在超时内结束并保存，不领取下一步。'
        elif body.action == 'resume' and data['status'] == 'paused':
            data['status'] = plan['status'] = 'running'
            text = '已继续 Windows 采集。'
        elif body.action == 'cancel' and data['status'] in ['running', 'paused']:
            data['status'] = plan['status'] = 'cancelled'
            data['lease'] = None
            text = '采集已取消；已保存记录保留，在途结果不再入库。'
        elif body.action == 'retry' and data['status'] != 'cancelled' and not data.get('lease'):
            step = next((s for s in data['steps'] if s['id'] == body.stepId), None)
            if not step or step['status'] != 'failed' or step['attempts'] >= 3:
                raise ValueError('只能重试失败步骤，每步最多三次尝试')
            step.update(status='pending', error='')
            if data['status'] != 'paused':
                data['status'] = plan['status'] = 'running'
            plan['steps'][-1].update(status='pending', reason='')
            text = step['title'] + '已重新排队；其他已保存步骤不会重新采集。'
        else:
            raise ValueError('本机采集支持暂停、继续、取消及失败步骤重试')
        self.inventory_plan_state(plan, data)
        row.payload = data
        plan['version'] += 1
        workflow.record(plan, 'inventory.' + body.action, text, at, body.stepId)
        return plan

    def save_inventory(self, db, run, row, data, kind, text, step_id):
        plan = deepcopy(run.payload)
        plan['version'] += 1
        plan['elapsed'] = min(1800, max(0, self.clock() - run.created_at))
        self.inventory_plan_state(plan, data)
        workflow.record(plan, kind, text, self.clock(), step_id)
        if data['status'] in ['completed', 'partial']:
            workflow.record(plan, 'inventory.finished', 'Windows 表项采集已结束；已保存结果可查看，失败步骤可单独重试。', self.clock())
        row.payload = data
        self.replace(db, run, plan, run.last_tick)

    def inventory_once(self, collector=read_windows_stage, networks=None, host=None):
        from .store import Run, InventoryRun, ObservationBatch, Conflict
        host = platform.node() if host is None else host
        with self.sessions() as db:
            ids = list(db.scalars(select(InventoryRun.id).join(Run, Run.id == InventoryRun.id)
                .where(Run.status.in_(['running', 'paused'])).order_by(Run.created_at)))
        for identifier in ids:
            try:
                with self.sessions.begin() as db:
                    run, row = db.get(Run, identifier), db.get(InventoryRun, identifier)
                    data = deepcopy(row.payload)
                    if data.get('agentId') or data['host'] != host or data['status'] not in ['running', 'paused']:
                        continue
                    lease = data.get('lease')
                    if lease:
                        if lease['until'] > self.clock():
                            continue
                        step = next(s for s in data['steps'] if s['id'] == lease['step'])
                        step.update(status='failed', error='采集进程中断或超时；未自动重复读取，可单独重试。')
                        data['lease'] = None
                        self.save_inventory(db, run, row, data, 'inventory.failed', step['title'] + '：' + step['error'], step['id'])
                        return True
                    if data['status'] != 'running':
                        continue
                    step = next((s for s in data['steps'] if s['status'] == 'pending'), None)
                    if not step:
                        continue
                    step.update(status='running', attempts=step['attempts'] + 1)
                    token, step_id, attempt = str(uuid4()), step['id'], step['attempts']
                    data['lease'] = {'step': step_id, 'token': token, 'until': self.clock() + 20}
                    self.save_inventory(db, run, row, data, 'inventory.step_started', f"开始 {step['title']}（第 {attempt} 次）", step_id)
            except Conflict:
                continue
            observed_at = workflow.iso(self.clock())
            try:
                permitted = allowed_networks() if networks is None else networks
                if any(not any(IPv4Address(ip) in n for n in permitted) for ip in data['targets']):
                    raise ValueError('scope revoked')
                if step_id != 'discovery' and not data['interfaces']:
                    raise ValueError('no saved interfaces')
                result = normalize_stage(step_id, collector(step_id), data['targets'], data['interfaces'], identifier, attempt, observed_at)
                error = ''
            except InventoryReadError as exc:
                result, error = None, str(exc)
            except Exception:
                # Never persist raw process stderr, exception text, environment or out-of-scope records.
                result = None
                error = '读取或校验失败；请核对 Windows 读取权限、保存范围和先前网卡结果，可单独重试。'
            for _ in range(3):
                try:
                    with self.sessions.begin() as db:
                        run, row = db.get(Run, identifier), db.get(InventoryRun, identifier)
                        current = deepcopy(row.payload)
                        lease = current.get('lease')
                        if current['status'] == 'cancelled' or not lease or lease['token'] != token:
                            return False
                        step = next(s for s in current['steps'] if s['id'] == step_id)
                        if self.clock() >= lease['until']:
                            result, error = None, '采集超时；在途结果未保存，可单独重试。'
                        # Recheck scope at publication, including revocation while the command ran.
                        permitted = allowed_networks() if networks is None else networks
                        if any(not any(IPv4Address(ip) in n for n in permitted) for ip in current['targets']):
                            result, error = None, '保存范围已撤回，本步骤未入库。'
                        step.update(status='failed' if error else 'completed', error=error, observedAt=observed_at)
                        if result:
                            step.update({key: result[key] for key in ['records', 'omitted', 'notes']})
                            if step_id == 'discovery':
                                current['interfaces'] = result['records']
                            if result['payload']:
                                body = result['payload']
                                # Share ingestion limits, identity checks and idempotency with manual batches.
                                from .observations import ObservationInput
                                _, payload, digest, _, duplicate = self.prepare_observation(db, identifier, ObservationInput(**body))
                                if not duplicate:
                                    db.add(ObservationBatch(run_id=identifier, id=payload['batchId'], payload=payload, digest=digest,
                                        status='pending', attempts=0, lease_until=0, summary='', error=''))
                        current['lease'] = None
                        text = step['title'] + ('：' + error if error else f"已保存 {len(step['records'])} 条记录，{step['omitted']} 条未纳入；规则分析独立排队。")
                        self.save_inventory(db, run, row, current, 'inventory.failed' if error else 'inventory.step_saved', text, step_id)
                    return True
                except Conflict:
                    continue
                except (ValueError, IntegrityError):
                    # Publish a failure on the next attempt; never leave a bad batch half-saved.
                    result, error = None, '保存校验未通过，已保存步骤保持不变，可核对证据 ID、范围或容量后重试。'
            return False
        return False
