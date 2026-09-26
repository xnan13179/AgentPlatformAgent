from copy import deepcopy
from uuid import uuid4, uuid5, UUID
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from . import engine as workflow
from .collection import preview, new_plan, probe_host, allowed_networks
from ipaddress import IPv4Address


class CollectionStore:
    @staticmethod
    def collection_view(db, identifier):
        from .store import CollectionRun
        row = db.get(CollectionRun, identifier)
        if not row:
            return None
        data = row.payload
        return {key: data[key] for key in ['status', 'targets', 'ports', 'processed', 'results', 'analysis']} | {
            'activeTarget': data['lease']['target'] if data.get('lease') else None,
            'executionPoint': '服务端 Worker 所在主机'}

    def create_collection(self, body, networks=None):
        from .store import Run, CollectionRun, fingerprint, Conflict
        identifier, at = str(body.requestId), self.clock()
        digest = fingerprint(body.model_dump(mode='json'))
        try:
            with self.sessions.begin() as db:
                existing = db.get(Run, identifier)
                if existing:
                    if existing.fingerprint != digest or existing.payload['executor'] != 'tcp-connect':
                        raise Conflict('同一 requestId 已提交不同任务')
                else:
                    checked = preview(body, networks)
                    plan = new_plan(identifier, checked['targets'], at)
                    db.add(Run(id=identifier, conversation_id=str(body.conversationId), title=body.title,
                        version=1, status='running', payload=plan, fingerprint=digest, last_tick=at, created_at=at))
                    db.add(CollectionRun(id=identifier, payload={
                        **checked, 'status': 'running', 'processed': 0, 'results': [], 'lease': None,
                        'allowExternalAnalysis': body.allowExternalAnalysis}))
                    self.append_events(db, identifier, plan['events'])
        except IntegrityError:
            raise Conflict('任务被同时提交，请使用原 requestId 重试') from None
        return self.get(identifier)

    def collection_control(self, db, run, body, at):
        from .store import CollectionRun
        row = db.get(CollectionRun, run.id)
        data, plan = deepcopy(row.payload), deepcopy(run.payload)
        if body.action == 'pause' and data['status'] == 'running':
            data['status'] = plan['status'] = 'paused'
        elif body.action == 'resume' and data['status'] == 'paused':
            data['status'] = plan['status'] = 'running'
        elif body.action == 'cancel' and data['status'] in ['running', 'paused']:
            data['status'] = plan['status'] = 'cancelled'
            data['lease'] = None
        else:
            raise ValueError('TCP 采集支持暂停、继续和取消；步骤由采集结果驱动')
        row.payload = data
        workflow.record(plan, 'collection.' + body.action, {'pause':'已暂停；正在进行的单台探测在超时内结束，结果仍保存。',
            'resume':'已继续采集。', 'cancel':'采集已取消；已保存结果保留，不再接收在途结果。'}[body.action], at)
        plan['version'] += 1
        return plan

    def save_collection(self, db, run, row, data, kind, text):
        plan = deepcopy(run.payload)
        plan['version'] += 1
        plan['elapsed'] = min(1800, max(0, self.clock() - run.created_at))
        # Publish the host result before the run-completed event. Both are committed
        # with the observation, so a resumed stream preserves the causal order.
        workflow.record(plan, kind, text, self.clock())
        if data['processed'] == len(data['targets']):
            partial = any(any(p['status'] in ['timeout', 'error'] for p in r['ports']) for r in data['results'])
            data['status'] = 'partial' if partial else 'completed'
            plan['status'] = 'completed'
            for index in [0, 1, 5]:
                plan['steps'][index]['status'] = 'completed'
            plan['steps'][1]['reason'] = '部分端口超时或失败，详见逐台结果。' if partial else '指定端口已检查，不代表主机没有其他服务或漏洞。'
            workflow.record(plan, 'collection.finished', f"采集结束：{data['processed']} 台已处理。" + plan['steps'][1]['reason'] + '批次分析独立进行。', self.clock())
        row.payload = data
        self.replace(db, run, plan, run.last_tick)

    def collect_once(self, probe=probe_host, networks=None):
        """One host at a time; claim and results are durable and fenced by lease token."""
        from .store import Run, CollectionRun, ObservationBatch, fingerprint, Conflict
        with self.sessions() as db:
            ids = list(db.scalars(select(CollectionRun.id).join(Run, Run.id == CollectionRun.id).where(Run.status.in_(['running', 'paused'])).order_by(Run.created_at)))
        for identifier in ids:
            try:
                with self.sessions.begin() as db:
                    run, row = db.get(Run, identifier), db.get(CollectionRun, identifier)
                    data = deepcopy(row.payload)
                    if data['status'] not in ['running', 'paused']:
                        continue
                    lease = data.get('lease')
                    if lease:
                        if lease['until'] > self.clock():
                            continue
                        # No silent re-probe after a crash; record the gap and move on.
                        data['results'].append({'target': lease['target'], 'ports': [{'port': p, 'status': 'error'} for p in data['ports']], 'note': 'Worker 中断或超时，未重试此目标。'})
                        data['processed'] += 1
                        data['lease'] = None
                        self.save_collection(db, run, row, data, 'collection.interrupted', f"{lease['target']} 采集中断，缺口已保存。")
                        return True
                    if data['status'] != 'running':
                        continue
                    target = data['targets'][data['processed']]
                    token = str(uuid4())
                    data['lease'] = {'target': target, 'token': token, 'until': self.clock() + 15}
                    self.save_collection(db, run, row, data, 'collection.target_started', f"开始检查 {target} 的 {len(data['ports'])} 个指定端口。")
            except Conflict:
                continue
            permitted = allowed_networks() if networks is None else networks
            try:
                if not any(IPv4Address(target) in net for net in permitted):
                    raise ValueError('scope revoked')
                results = probe(target, data['ports'], data['timeout'])
                if sorted(p['port'] for p in results) != sorted(data['ports']) or any(p['status'] not in ['open', 'closed', 'timeout', 'error'] for p in results):
                    raise ValueError('invalid probe output')
            except Exception:
                results = [{'port': p, 'status': 'error'} for p in data['ports']]
            for _ in range(3):
                try:
                    with self.sessions.begin() as db:
                        run, row = db.get(Run, identifier), db.get(CollectionRun, identifier)
                        current = deepcopy(row.payload)
                        lease = current.get('lease')
                        if current['status'] == 'cancelled' or not lease or lease['token'] != token:
                            return False
                        if self.clock() >= lease['until']:
                            results = [{'port': p, 'status': 'error'} for p in current['ports']]
                        opens = [p['port'] for p in results if p['status'] == 'open']
                        responding = any(p['status'] in ['open', 'closed'] for p in results)
                        current['results'].append({'target': target, 'ports': results, 'note': 'TCP 响应不证明服务身份，超时不证明主机不存在。'})
                        current['processed'] += 1
                        current['lease'] = None
                        if responding:
                            batch_id = str(uuid5(UUID(identifier), target))
                            payload = {'batchId': batch_id, 'source': 'TCP 连接采集', 'observedAt': workflow.iso(self.clock()),
                                'assets': [{'id': 'ip-' + target, 'ip': target, 'name': target, 'ports': opens}], 'links': []}
                            db.add(ObservationBatch(run_id=identifier, id=batch_id, payload=payload, digest=fingerprint(payload),
                                status='pending', attempts=0, lease_until=0, summary='', error=''))
                        text = f"{target} 结果已保存（{current['processed']}/{len(current['targets'])}）：" + '，'.join(f"{p['port']}={p['status']}" for p in results)
                        self.save_collection(db, run, row, current, 'collection.target_saved', text + ('；资产已入图，批次分析排队。' if responding else '；未获得有效响应，保留为缺口。'))
                    return True
                except Conflict:
                    continue
            return False
        return False
