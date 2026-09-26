"""Agent identity, read-only command leases and atomic result receipts."""
from copy import deepcopy
import hashlib
import hmac
import json
from ipaddress import IPv4Address
from uuid import uuid4
from sqlalchemy import select, update, func
from sqlalchemy.exc import IntegrityError
from . import engine as workflow
from .collection import allowed_networks, expand_targets
from .windows_inventory import STAGES, inventory_plan, normalize_stage
from .observations import ObservationInput
from .agent_models import AgentDenied, AgentCommandGone


def secret_hash(value):
    return hashlib.sha256(value.encode()).hexdigest()


def check_scope(targets, permitted=None):
    networks = allowed_networks() if permitted is None else permitted
    if not networks or any(not any(IPv4Address(ip) in n for n in networks) for ip in targets):
        raise ValueError('Agent 范围不在服务端当前授权白名单内')


class AgentStore:
    def agent_view(self, row):
        data = row.payload
        state = ('revoked' if data['revoked'] else
                 ('expired' if self.clock() >= data['expires'] else 'pending') if not data.get('secret') else
                 'online' if row.last_seen and self.clock() - row.last_seen < 30 else 'offline')
        return {'id': row.id, 'name': data['name'], 'targets': data['targets'], 'status': state,
                'hostname': data.get('hostname', ''), 'version': data.get('version', ''),
                'lastSeenAt': workflow.iso(row.last_seen) if row.last_seen else None,
                'enrollmentExpiresAt': workflow.iso(data['expires']), 'capabilities': data.get('capabilities', [])}

    def list_agents(self):
        from .store import Agent
        with self.sessions() as db:
            return [self.agent_view(row) for row in db.scalars(select(Agent).order_by(Agent.id))]

    @staticmethod
    def lock_agent(db, row, **values):
        from .store import Agent, Conflict
        result = db.execute(update(Agent).where(Agent.id == row.id, Agent.revision == row.revision)
                            .values(revision=row.revision + 1, **values), execution_options={'synchronize_session': False})
        if result.rowcount != 1:
            raise Conflict('Agent 状态已更新，请使用原请求重试')

    def create_agent(self, body):
        from .store import Agent, Conflict, fingerprint
        identifier = str(body.requestId)
        digest = fingerprint(body.model_dump(mode='json'))
        try:
            with self.sessions.begin() as db:
                row = db.get(Agent, identifier)
                if row:
                    if row.payload['fingerprint'] != digest:
                        raise Conflict('同一接入编号已用于不同配置')
                    return self.agent_view(row)
                targets = expand_targets(body.targets)
                check_scope(targets)
                if db.scalar(select(func.count()).select_from(Agent)) >= 100:
                    raise ValueError('开发版本最多保存 100 个 Agent 身份')
                row = Agent(id=identifier, revision=1, last_seen=0, payload={
                    'name': body.name, 'targets': targets, 'fingerprint': digest,
                    'enrollment': secret_hash(body.enrollmentSecret), 'expires': self.clock() + 900,
                    'revoked': False, 'secret': '', 'active': None})
                db.add(row)
                return self.agent_view(row)
        except IntegrityError:
            raise Conflict('接入编号同时创建，请使用原请求重试') from None

    def register_agent(self, identifier, body):
        from .store import Agent, fingerprint
        with self.sessions.begin() as db:
            row = db.get(Agent, identifier)
            if not row or row.payload['revoked'] or not hmac.compare_digest(row.payload['enrollment'], secret_hash(body.enrollmentSecret)):
                raise AgentDenied()
            data = deepcopy(row.payload)
            digest = fingerprint(body.model_dump(mode='json'))
            if data['secret']:
                # A lost registration response can be retried, but the identity cannot be rebound.
                if data.get('registration') != digest:
                    raise AgentDenied()
                return self.agent_view(row)
            if self.clock() >= data['expires']:
                raise AgentDenied()
            check_scope(data['targets'])
            data.update(secret=secret_hash(body.agentSecret), registration=digest, hostname=body.hostname,
                        version=body.version, capabilities=body.capabilities)
            self.lock_agent(db, row, payload=data, last_seen=self.clock())
            row.payload, row.last_seen = data, self.clock()
            return self.agent_view(row)

    @staticmethod
    def require_agent(db, identifier, token):
        from .store import Agent
        row = db.get(Agent, identifier)
        if not row or row.payload['revoked'] or not row.payload['secret'] or not hmac.compare_digest(row.payload['secret'], secret_hash(token)):
            raise AgentDenied()
        return row

    def heartbeat_agent(self, identifier, token):
        with self.sessions.begin() as db:
            row = self.require_agent(db, identifier, token)
            self.lock_agent(db, row, last_seen=self.clock())
            row.last_seen = self.clock()
            return self.agent_view(row)

    def revoke_agent(self, identifier):
        from .store import Agent, Missing, AgentCommandRow, Run, InventoryRun
        with self.sessions.begin() as db:
            row = db.get(Agent, identifier)
            if not row:
                raise Missing('Agent 不存在')
            data = deepcopy(row.payload)
            data['revoked'] = True
            self.lock_agent(db, row, payload=data)
            row.payload = data
            for command in db.scalars(select(AgentCommandRow).where(AgentCommandRow.agent_id == identifier, AgentCommandRow.status == 'issued')):
                command.status = 'revoked'
            # Pause assigned runs so revocation is visible and no pending work executes.
            for inventory in db.scalars(select(InventoryRun)):
                value = deepcopy(inventory.payload)
                if value.get('agentId') != identifier or value['status'] not in ['running', 'paused']:
                    continue
                run = db.get(Run, inventory.id)
                if value.get('lease'):
                    step = next(s for s in value['steps'] if s['id'] == value['lease']['step'])
                    step.update(status='failed', error='Agent 身份已撤销，在途结果不再接收。')
                value.update(status='paused', lease=None)
                plan = deepcopy(run.payload)
                plan['status'] = 'paused'
                run.payload = plan
                self.save_inventory(db, run, inventory, value, 'inventory.agent_revoked', 'Agent 身份已撤销，任务已暂停；已保存结果保留。', None)
            return self.agent_view(row)

    def preview_agent_inventory(self, body, db=None):
        from .store import Agent, Missing
        if db is None:
            with self.sessions() as session:
                return self.preview_agent_inventory(body, session)
        row = db.get(Agent, str(body.agentId))
        if not row:
            raise Missing('Agent 不存在')
        if self.agent_view(row)['status'] != 'online':
            raise ValueError('请先连接在线的 Windows Agent')
        targets = expand_targets(body.targets)
        check_scope(targets)
        if not set(targets) <= set(row.payload['targets']):
            raise ValueError('任务范围超出该 Agent 的授权保存范围')
        return {'agentId': row.id, 'targets': targets, 'host': row.payload['hostname'],
                'executionPoint': 'Windows Agent · ' + row.payload['name'] + ' / ' + row.payload['hostname'],
                'capabilities': [title for _, title in STAGES],
                'gaps': ['读取所选 Agent 所在机器的已有表项，不主动探测',
                         '按步骤保存并回传；路由和邻居缓存不证明物理直连', '采集使用本地规则分析，不发送至外部模型']}

    def create_agent_inventory(self, body):
        from .store import Run, InventoryRun, Agent, Conflict, fingerprint
        identifier, at = str(body.requestId), self.clock()
        digest = fingerprint({'executor': 'windows-agent', **body.model_dump(mode='json')})
        try:
            with self.sessions.begin() as db:
                existing = db.get(Run, identifier)
                if existing:
                    if existing.fingerprint != digest:
                        raise Conflict('同一 requestId 已提交不同任务')
                else:
                    checked = self.preview_agent_inventory(body, db)
                    self.lock_agent(db, db.get(Agent, str(body.agentId)))
                    plan = inventory_plan(identifier, checked['targets'], at)
                    plan['executor'] = 'windows-agent'
                    workflow.record(plan, 'inventory.started', checked['executionPoint'] + '：等待 Agent 领取只读采集步骤。', at)
                    db.add(Run(id=identifier, conversation_id=str(body.conversationId), title=body.title,
                               version=1, status='running', payload=plan, fingerprint=digest, last_tick=at, created_at=at))
                    db.add(InventoryRun(id=identifier, payload={**checked, 'status': 'running', 'lease': None, 'interfaces': [],
                        'steps': [{'id': key, 'title': title, 'status': 'pending', 'attempts': 0, 'observedAt': None,
                                   'records': [], 'omitted': 0, 'notes': [], 'error': ''} for key, title in STAGES]}))
                    self.append_events(db, identifier, plan['events'])
        except IntegrityError:
            raise Conflict('任务被同时提交，请使用原 requestId 重试') from None
        return self.get(identifier)

    def expire_agent_commands(self):
        from .store import AgentCommandRow, Run, InventoryRun, Conflict
        with self.sessions() as db:
            ids = list(db.scalars(select(AgentCommandRow.id).where(AgentCommandRow.status == 'issued', AgentCommandRow.expires <= self.clock())))
        for identifier in ids:
            try:
                with self.sessions.begin() as db:
                    command = db.get(AgentCommandRow, identifier)
                    if command.status != 'issued':
                        continue
                    run, row = db.get(Run, command.run_id), db.get(InventoryRun, command.run_id)
                    data = deepcopy(row.payload)
                    if (data.get('lease') or {}).get('token') == identifier and data['status'] != 'cancelled':
                        step = next(s for s in data['steps'] if s['id'] == command.payload['stepId'])
                        step.update(status='failed', error='Agent 结果确认超时；未自动重跑，可单独重试。')
                        data['lease'] = None
                        self.save_inventory(db, run, row, data, 'inventory.failed', step['title'] + '：' + step['error'], step['id'])
                    # CAS prevents a successful concurrent result from being overwritten.
                    changed = db.execute(update(AgentCommandRow).where(AgentCommandRow.id == identifier, AgentCommandRow.status == 'issued')
                                         .values(status='expired'), execution_options={'synchronize_session': False})
                    if changed.rowcount != 1:
                        raise Conflict('命令状态已变化')
            except Conflict:
                continue

    def poll_agent(self, identifier, token):
        from .store import AgentCommandRow, InventoryRun, Run
        self.expire_agent_commands()
        with self.sessions.begin() as db:
            agent = self.require_agent(db, identifier, token)
            self.lock_agent(db, agent, last_seen=self.clock())
            existing = db.scalar(select(AgentCommandRow).where(AgentCommandRow.agent_id == identifier, AgentCommandRow.status == 'issued'))
            if existing:
                run = db.get(Run, existing.run_id)
                if run.status == 'cancelled':
                    existing.status = 'cancelled'
                else:
                    # Reply loss/reconnect returns the same command, never a second lease.
                    return {'command': existing.payload}
            for row in db.scalars(select(InventoryRun).join(Run, Run.id == InventoryRun.id).where(Run.status == 'running').order_by(Run.created_at)):
                data = deepcopy(row.payload)
                if data.get('agentId') != identifier or data.get('lease'):
                    continue
                step = next((s for s in data['steps'] if s['status'] == 'pending'), None)
                if not step:
                    continue
                run = db.get(Run, row.id)
                try:
                    check_scope(data['targets'])
                except ValueError:
                    step.update(status='failed', error='服务端授权保存范围已撤回，本步骤未派发。')
                    self.save_inventory(db, run, row, data, 'inventory.failed', step['error'], step['id'])
                    return {'command': None}
                if step['id'] != 'discovery' and not data['interfaces']:
                    step.update(status='failed', error='缺少已保存网卡记录，请先重试网卡步骤。')
                    self.save_inventory(db, run, row, data, 'inventory.failed', step['error'], step['id'])
                    return {'command': None}
                step.update(status='running', attempts=step['attempts'] + 1)
                command_id, expires = str(uuid4()), self.clock() + 60
                command = {'id': command_id, 'runId': row.id, 'action': 'windows-inventory-v1',
                           'stepId': step['id'], 'attempt': step['attempts'], 'targets': data['targets'],
                           'interfaces': data['interfaces'], 'expiresAt': workflow.iso(expires)}
                db.add(AgentCommandRow(id=command_id, agent_id=identifier, run_id=row.id, status='issued',
                                      expires=expires, payload=command, digest=''))
                data['lease'] = {'step': step['id'], 'token': command_id, 'until': expires}
                self.save_inventory(db, run, row, data, 'inventory.step_started', 'Agent 已领取：' + step['title'], step['id'])
                return {'command': command}
        return {'command': None}

    def agent_result(self, identifier, token, body):
        from .store import AgentCommandRow, InventoryRun, Run, ObservationBatch, Conflict, fingerprint
        value = body.model_dump(mode='json')
        if len(json.dumps(value).encode()) > 256 * 1024:
            raise ValueError('采集结果超过大小上限')
        digest = fingerprint(value)
        with self.sessions.begin() as db:
            agent = self.require_agent(db, identifier, token)
            self.lock_agent(db, agent, last_seen=self.clock())
            command = db.get(AgentCommandRow, str(body.commandId))
            if not command or command.agent_id != identifier:
                raise AgentDenied()
            if command.status == 'accepted':
                if command.digest != digest:
                    raise Conflict('同一命令已保存不同结果')
                return {'accepted': True, 'replayed': True}
            run, row = db.get(Run, command.run_id), db.get(InventoryRun, command.run_id)
            data = deepcopy(row.payload)
            lease = data.get('lease') or {}
            if command.status != 'issued' or command.expires <= self.clock() or lease.get('token') != command.id or data['status'] == 'cancelled':
                raise AgentCommandGone()
            check_scope(data['targets'])
            observed = body.observedAt.timestamp()
            if not command.expires - 90 <= observed <= self.clock() + 30:
                raise ValueError('采集时间超出命令期限，请校准 Agent 时钟')
            step_id = command.payload['stepId']
            step = next(s for s in data['steps'] if s['id'] == step_id)
            errors = {'timeout': '只读命令超时', 'read_failed': 'Windows 读取失败', 'unsupported': 'Agent 不支持此能力',
                      'interrupted': 'Agent 在执行中重启；未自动重复读取', 'invalid_output': '表项超过上限或格式无效'}
            error = errors.get(body.errorCode, '')
            if not error:
                result = normalize_stage(step_id, body.rows, data['targets'], data['interfaces'], run.id, step['attempts'], value['observedAt'])
                result['omitted'] += body.omitted
                if body.omitted:
                    result['notes'].append(f'Agent 已在本机过滤 {body.omitted} 条范围外或无效表项。')
                step.update({key: result[key] for key in ['records', 'omitted', 'notes']})
                if step_id == 'discovery':
                    data['interfaces'] = result['records']
                if result['payload']:
                    result['payload']['source'] = 'Agent ' + identifier[:8] + ' / ' + dict(STAGES)[step_id]
                    _, payload, batch_digest, _, duplicate = self.prepare_observation(db, run.id, ObservationInput(**result['payload']))
                    if not duplicate:
                        db.add(ObservationBatch(run_id=run.id, id=payload['batchId'], payload=payload, digest=batch_digest,
                                                status='pending', attempts=0, lease_until=0, summary='', error=''))
            step.update(status='failed' if error else 'completed', error=error, observedAt=value['observedAt'])
            data['lease'] = None
            self.save_inventory(db, run, row, data, 'inventory.failed' if error else 'inventory.step_saved',
                                step['title'] + ('：' + error if error else f"：Agent 回传 {len(step['records'])} 条记录，已保存。"), step_id)
            command.status, command.digest = 'accepted', digest
            return {'accepted': True, 'replayed': False}
