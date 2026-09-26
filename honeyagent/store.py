"""Atomic run state, commands and event history; API and worker share this store."""
import hashlib
import json
import time
from pathlib import Path
from sqlalchemy import JSON, Float, Integer, String, UniqueConstraint, create_engine, select, update
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from sqlalchemy.exc import IntegrityError
from . import engine as workflow
from .observation_store import ObservationStore
from .collection_store import CollectionStore
from .inventory_store import InventoryStore
from .agent_store import AgentStore


class Conflict(Exception):
    pass


class Missing(Exception):
    pass


class Base(DeclarativeBase):
    pass


class Run(Base):
    __tablename__ = "runs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    conversation_id: Mapped[str] = mapped_column(String(36), index=True)
    title: Mapped[str] = mapped_column(String(100))
    version: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(30), index=True)
    payload: Mapped[dict] = mapped_column(JSON)
    fingerprint: Mapped[str] = mapped_column(String(64))
    last_tick: Mapped[float] = mapped_column(Float)
    created_at: Mapped[float] = mapped_column(Float)


class Event(Base):
    __tablename__ = "run_events"
    run_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    sequence: Mapped[int] = mapped_column(Integer, primary_key=True)
    payload: Mapped[dict] = mapped_column(JSON)


class Receipt(Base):
    __tablename__ = "command_receipts"
    request_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(36), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    applied_version: Mapped[int] = mapped_column(Integer)


class Heartbeat(Base):
    __tablename__ = "worker_heartbeat"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    at: Mapped[float] = mapped_column(Float)


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


class ObservationBatch(Base):
    __tablename__ = "observation_batches"
    run_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    payload: Mapped[dict] = mapped_column(JSON)
    digest: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(20), index=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    lease_until: Mapped[float] = mapped_column(Float, default=0)
    summary: Mapped[str] = mapped_column(String(6000), default="")
    error: Mapped[str] = mapped_column(String(500), default="")


class CollectionRun(Base):
    __tablename__ = 'collection_runs'
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    payload: Mapped[dict] = mapped_column(JSON)


class InventoryRun(Base):
    __tablename__ = 'inventory_runs'
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    payload: Mapped[dict] = mapped_column(JSON)


class Agent(Base):
    __tablename__ = 'agents'
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    revision: Mapped[int] = mapped_column(Integer)
    last_seen: Mapped[float] = mapped_column(Float)
    payload: Mapped[dict] = mapped_column(JSON)


class AgentCommandRow(Base):
    __tablename__ = 'agent_commands'
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(36), index=True)
    run_id: Mapped[str] = mapped_column(String(36), index=True)
    status: Mapped[str] = mapped_column(String(20), index=True)
    expires: Mapped[float] = mapped_column(Float)
    payload: Mapped[dict] = mapped_column(JSON)
    digest: Mapped[str] = mapped_column(String(64))


class Store(ObservationStore, CollectionStore, InventoryStore, AgentStore):
    def __init__(self, url="sqlite:///.local/control-plane.db", clock=time.time):
        if url.startswith("sqlite:///") and url != "sqlite:///:memory:":
            Path(url.removeprefix("sqlite:///")).parent.mkdir(parents=True, exist_ok=True)
        self.engine = create_engine(url, connect_args={"check_same_thread": False, "timeout": 30} if url.startswith("sqlite") else {})
        # Development bootstrap. A production schema migration is required before upgrading existing installations.
        Base.metadata.create_all(self.engine)
        self.sessions = sessionmaker(self.engine, expire_on_commit=False)
        self.clock = clock

    def close(self):
        self.engine.dispose()

    @staticmethod
    def view(run):
        return {"id": run.id, "conversationId": run.conversation_id, "title": run.title,
                "revision": run.version, "plan": run.payload, "createdAt": workflow.iso(run.created_at)}

    def get(self, identifier):
        with self.sessions() as db:
            run = db.get(Run, identifier)
            if not run:
                raise Missing("任务不存在")
            return {**self.view(run), "topology": self.topology_view(db, identifier), "collection": self.collection_view(db, identifier), "inventory": self.inventory_view(db, identifier)}

    def list(self, conversation_id):
        with self.sessions() as db:
            return [self.view(r) for r in db.scalars(select(Run).where(Run.conversation_id == conversation_id).order_by(Run.created_at.desc()).limit(30))]

    def create(self, body):
        data = body.model_dump(mode="json", exclude_none=True)
        identifier, digest, at = str(body.plan.id), fingerprint(data), self.clock()
        try:
            with self.sessions.begin() as db:
                existing = db.get(Run, identifier)
                if existing:
                    if existing.fingerprint != digest:
                        raise Conflict("同一计划 ID 已提交不同内容，请新建任务")
                    return self.view(existing)
                plan = workflow.start(data["plan"], at)
                run = Run(id=identifier, conversation_id=str(body.conversationId), title=body.title,
                          version=plan["version"], status=plan["status"], payload=plan,
                          fingerprint=digest, last_tick=at, created_at=at)
                db.add(run)
                self.append_events(db, identifier, plan["events"])
                return self.view(run)
        except IntegrityError:
            # A concurrent create can win; the caller may retry the same body safely.
            raise Conflict("任务已被同时提交，请使用相同内容重试") from None

    @staticmethod
    def append_events(db, identifier, events):
        for event in events:
            db.add(Event(run_id=identifier, sequence=event["sequence"], payload=event))

    def replace(self, db, run, plan, at):
        result = db.execute(update(Run).where(Run.id == run.id, Run.version == run.version).values(
            version=plan["version"], status=plan["status"], payload=plan, last_tick=at), execution_options={"synchronize_session": False})
        if result.rowcount != 1:
            raise Conflict("任务已有更新，请刷新后重试")
        self.append_events(db, run.id, plan["events"][len(run.payload["events"]):])

    def command(self, identifier, body):
        digest = fingerprint({"runId": identifier, **body.model_dump(mode="json", exclude_none=True)})
        try:
            with self.sessions.begin() as db:
                run = db.get(Run, identifier)
                if not run:
                    raise Missing("任务不存在")
                receipt = db.get(Receipt, str(body.requestId))
                if receipt:
                    if receipt.fingerprint != digest:
                        raise Conflict("同一 requestId 不能用于不同操作")
                    return {"run": self.view(run), "appliedVersion": receipt.applied_version, "replayed": True}
                if run.version != body.expectedVersion:
                    raise Conflict("任务版本已变化，请刷新后重试")
                at = self.clock()
                if run.payload['executor'] in ['windows-local', 'windows-agent']:
                    plan = self.inventory_control(db, run, body, at)
                else:
                    plan = self.collection_control(db, run, body, at) if run.payload['executor'] == 'tcp-connect' else workflow.command(run.payload, body, at)
                if body.action == 'cancel':
                    for batch in db.scalars(select(ObservationBatch).where(ObservationBatch.run_id == identifier, ObservationBatch.status.in_(['pending', 'running']))):
                        batch.status, batch.error = 'failed', '任务已取消，分析停止；观测已保存。'
                        workflow.record(plan, 'analysis.cancelled', f'批次 {batch.id[:8]} 分析停止，已保存观测保留。', at)
                self.replace(db, run, plan, at)
                db.add(Receipt(request_id=str(body.requestId), run_id=identifier, fingerprint=digest, applied_version=plan["version"]))
                result = {**self.view(run), "revision": plan["version"], "plan": plan}
                return {"run": result, "appliedVersion": plan["version"], "replayed": False}
        except IntegrityError:
            raise Conflict("操作已被同时处理，请使用原 requestId 重试") from None

    def events(self, identifier, after=0):
        with self.sessions() as db:
            if not db.get(Run, identifier):
                raise Missing("任务不存在")
            return [e.payload for e in db.scalars(select(Event).where(Event.run_id == identifier, Event.sequence > after).order_by(Event.sequence).limit(100))]

    def work_once(self, worker_id):
        at = self.clock()
        with self.sessions.begin() as db:
            db.merge(Heartbeat(id=worker_id, at=at))
            identifiers = list(db.scalars(select(Run.id).where(Run.status == "running")))
        advanced = 0
        for identifier in identifiers:
            try:
                with self.sessions.begin() as db:
                    run = db.get(Run, identifier)
                    delta = max(0, at - run.last_tick)
                    if run.status != "running" or run.payload['executor'] != 'demo' or delta < 0.5:
                        continue
                    # Count only a bounded worker interval, never the entire offline gap.
                    plan = workflow.tick(run.payload, min(delta, 2), at)
                    if delta > 5:
                        workflow.record(plan, "worker.resumed", "Worker 已恢复；中断期间不计为已执行时间。", at)
                    self.replace(db, run, plan, at)
                    advanced += 1
            except Conflict:
                # Another worker or a user command won the atomic version update.
                continue
        return advanced

    def worker_status(self):
        with self.sessions() as db:
            last = db.scalar(select(Heartbeat.at).order_by(Heartbeat.at.desc()).limit(1))
        return {"online": last is not None and self.clock() - last < 6,
                "lastSeenAt": workflow.iso(last) if last is not None else None}
