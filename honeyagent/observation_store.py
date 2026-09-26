"""Durable observation ingestion and independently retryable analysis."""
from copy import deepcopy
from datetime import timezone
from types import SimpleNamespace
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from . import engine as workflow
from .observations import materialize, analyze_batch, evidence_records


class ObservationStore:
    @staticmethod
    def topology_view(db, identifier):
        from .store import ObservationBatch, CollectionRun
        rows = list(db.scalars(select(ObservationBatch).where(ObservationBatch.run_id == identifier)))
        collection = db.get(CollectionRun, identifier)
        mode = collection.payload['analysis'] if collection else 'rules'
        return {"raw": materialize(rows), "batches": [
            {"id": r.id, "source": r.payload["source"], "observedAt": r.payload["observedAt"],
             "assetCount": len(r.payload["assets"]), "linkCount": len(evidence_records(r.payload)),
             "status": r.status, "attempts": r.attempts, "summary": r.summary, "error": r.error, "mode": mode}
            for r in sorted(rows, key=lambda r: (r.payload['observedAt'], r.id))]}

    def observation_event(self, db, run, kind, text):
        plan = deepcopy(run.payload)
        plan["version"] += 1
        workflow.record(plan, kind, text, self.clock())
        if len(plan['events']) > 3000:
            raise ValueError('事件记录已达上限，请新建运行')
        # Ingestion must not reset the demo executor's elapsed interval.
        self.replace(db, run, plan, run.last_tick)

    def prepare_observation(self, db, identifier, body):
        """Read-only validation shared by preview and the committing transaction."""
        from .store import Run, ObservationBatch, Missing, Conflict, fingerprint
        data = body.model_dump(mode='json', exclude_none=True)
        # Preserve fingerprints of pre-ARP/FDB batches on idempotent replay.
        for key in ('arp', 'fdb', 'routes'):
            if not data[key]:
                data.pop(key)
        digest = fingerprint(data)
        data['observedAt'] = body.observedAt.astimezone(timezone.utc).isoformat()
        run = db.get(Run, identifier)
        if not run:
            raise Missing('任务不存在')
        rows = list(db.scalars(select(ObservationBatch).where(ObservationBatch.run_id == identifier)))
        existing = next((r for r in rows if r.id == str(body.batchId)), None)
        if existing:
            if existing.digest != digest:
                raise Conflict('同一 batchId 已提交不同内容')
            return run, data, digest, rows, True
        if run.status == 'cancelled':
            raise Conflict('任务已取消，不能追加观测')
        if body.observedAt.timestamp() > self.clock() + 300:
            raise ValueError('观测时间不能晚于当前时间 5 分钟')
        if len(rows) >= 100 or sum(len(evidence_records(r.payload)) for r in rows) + len(evidence_records(data)) > 3000:
            raise ValueError('批次数或证据数已达上限，请新建运行')
        known = {a['id']: a['ip'] for r in rows for a in r.payload['assets']}
        evidence_ids = {e['id'] for r in rows for e in evidence_records(r.payload)}
        for a in data['assets']:
            if a['ip'] not in run.payload['scope']:
                raise ValueError('资产超出已确认任务范围')
            if a['id'] in known and known[a['id']] != a['ip']:
                raise Conflict('资产 ID 已绑定其他 IP，请人工核对')
            known[a['id']] = a['ip']
        if len(known) > 300:
            raise ValueError('本次运行最多保存 300 台资产')
        if any(e['ip'] not in run.payload['scope'] for e in data.get('arp', [])):
            raise ValueError('ARP 地址超出已确认任务范围')
        if any(e['nextHop'] != '0.0.0.0' and e['nextHop'] not in run.payload['scope'] for e in data.get('routes', [])):
            raise ValueError('路由下一跳超出已确认任务范围')
        for record in evidence_records(data):
            if record['id'] in evidence_ids:
                raise Conflict('证据 ID 已存在；重试请使用原 batchId')
        return run, data, digest, rows, False

    def preview_observation(self, identifier, body):
        with self.sessions() as db:
            run, data, _, rows, duplicate = self.prepare_observation(db, identifier, body)
            proposed = rows if duplicate else [*rows, SimpleNamespace(id=str(body.batchId), payload=data)]
            return {'revision': run.version, 'duplicate': duplicate, 'raw': materialize(proposed)}

    def ingest(self, identifier, body):
        from .store import ObservationBatch, Conflict
        try:
            with self.sessions.begin() as db:
                run, data, digest, _, duplicate = self.prepare_observation(db, identifier, body)
                if not duplicate:
                    db.add(ObservationBatch(run_id=identifier, id=str(body.batchId), payload=data, digest=digest,
                        status='pending', attempts=0, lease_until=0, summary='', error=''))
                    self.observation_event(db, run, 'observation.saved',
                        f"批次 {str(body.batchId)[:8]} 已校验并保存：{len(data['assets'])} 条资产、{len(evidence_records(data))} 条证据；独立分析排队中。")
        except IntegrityError:
            raise Conflict('批次被同时提交，请使用原 batchId 重试') from None
        return self.get(identifier)

    def retry_analysis(self, identifier, batch_id, body):
        from .store import Run, ObservationBatch, Receipt, Missing, Conflict, fingerprint
        digest = fingerprint({'run': identifier, 'batch': batch_id, **body.model_dump(mode='json')})
        try:
            with self.sessions.begin() as db:
                run, row = db.get(Run, identifier), db.get(ObservationBatch, (identifier, batch_id))
                if not run or not row:
                    raise Missing('任务或批次不存在')
                receipt = db.get(Receipt, str(body.requestId))
                if receipt:
                    if receipt.fingerprint != digest:
                        raise Conflict('同一 requestId 不能用于不同操作')
                else:
                    if run.version != body.expectedVersion:
                        raise Conflict('任务版本已变化，请刷新后重试')
                    if run.status == 'cancelled' or row.status != 'failed' or row.attempts >= 3:
                        raise Conflict('只能重试未取消任务的失败分析，最多 3 次尝试')
                    row.status, row.error, row.summary = 'pending', '', ''
                    self.observation_event(db, run, 'analysis.queued', f'批次 {batch_id[:8]} 仅重试分析，已保存观测不重新采集。')
                    db.add(Receipt(request_id=str(body.requestId), run_id=identifier, fingerprint=digest, applied_version=run.version + 1))
        except IntegrityError:
            raise Conflict('重试操作被同时提交，请使用原 requestId 重试') from None
        return self.get(identifier)

    def analyze_once(self, analyzer=analyze_batch):
        """Claim first, analyze outside DB transactions, publish with attempt fencing.

        The built-in adapter is local. A future remote adapter must have a timeout
        shorter than this lease. Expired work fails visibly, without infinite retry.
        """
        from .store import Run, ObservationBatch, CollectionRun, Conflict
        at = self.clock()
        with self.sessions() as db:
            candidates = list(db.execute(select(ObservationBatch.run_id, ObservationBatch.id)
                .join(Run, Run.id == ObservationBatch.run_id)
                .where(ObservationBatch.status.in_(['pending', 'running']), Run.status != 'cancelled')
                .order_by(ObservationBatch.id).limit(100)))
        for identifier, batch_id in candidates:
            try:
                with self.sessions.begin() as db:
                    run, row = db.get(Run, identifier), db.get(ObservationBatch, (identifier, batch_id))
                    if run.status == 'cancelled':
                        continue
                    if row.status == 'running':
                        if row.lease_until > at:
                            continue
                        row.status, row.error = 'failed', '分析中断或超时；观测已保存，可单独重试。'
                        self.observation_event(db, run, 'analysis.failed', f'批次 {batch_id[:8]} 分析中断；观测保留。')
                        return True
                    if row.status != 'pending':
                        continue
                    row.status, row.attempts, row.lease_until = 'running', row.attempts + 1, at + 30
                    attempt, payload = row.attempts, deepcopy(row.payload)
                    collection = db.get(CollectionRun, identifier)
                    use_model = bool(collection and collection.payload['analysis'] == 'siliconflow' and collection.payload['allowExternalAnalysis'])
                    self.observation_event(db, run, 'analysis.started', f"批次 {batch_id[:8]} 开始{'硅基流动' if use_model else '规则'}分析（第 {attempt} 次）。")
            except Conflict:
                continue
            try:
                if use_model and analyzer is analyze_batch:
                    from .model_analysis import analyze_model
                    summary = analyze_model(payload, lambda text: self.analysis_delta(identifier, batch_id, attempt, text))
                else:
                    summary = analyzer(payload)
                if not isinstance(summary, str) or not summary.strip() or len(summary) > 6000:
                    raise ValueError('invalid analysis output')
                error = ''
            except Exception:
                # Never return provider exception text: it can contain secrets/raw data.
                summary, error = '', '分析失败；观测已保存，可单独重试。'
            for _ in range(3):
                try:
                    with self.sessions.begin() as db:
                        run, row = db.get(Run, identifier), db.get(ObservationBatch, (identifier, batch_id))
                        if row.status != 'running' or row.attempts != attempt:
                            return False
                        if self.clock() >= row.lease_until or run.status == 'cancelled':
                            summary, error = '', '分析中断或超时；观测已保存。'
                        row.status, row.summary, row.error = ('failed' if error else 'completed'), (summary or row.summary), error
                        self.observation_event(db, run, 'analysis.' + row.status, f'批次 {batch_id[:8]}：' + (error or summary))
                    return True
                except Conflict:
                    continue
            return False  # Lease expiration exposes an interrupted completion to the UI.
        return False

    def analysis_delta(self, identifier, batch_id, attempt, text):
        from .store import Run, ObservationBatch, Conflict
        for _ in range(3):
            try:
                with self.sessions.begin() as db:
                    run, row = db.get(Run, identifier), db.get(ObservationBatch, (identifier, batch_id))
                    if run.status == 'cancelled' or row.status != 'running' or row.attempts != attempt or self.clock() >= row.lease_until:
                        raise ValueError('分析已取消或租约失效')
                    delta = text[len(row.summary):]
                    if not text.startswith(row.summary) or len(text) > 6000:
                        raise ValueError('分析片段不连续')
                    if not delta:
                        return
                    row.summary = text
                    self.observation_event(db, run, 'analysis.delta', f'批次 {batch_id[:8]} · AI 生成中：' + delta)
                return
            except Conflict:
                continue
        raise ValueError('分析片段保存冲突，请重试')
