from typing import Literal
from datetime import datetime
from uuid import UUID
from pydantic import Field, model_validator
from .plan_models import Contract, ExecutionPlan
from .observations import TopologyView
from .collection import CollectionView
from .windows_inventory import InventoryView


class CreateRun(Contract):
    conversationId: UUID
    title: str = Field(min_length=1, max_length=100)
    plan: ExecutionPlan

    @model_validator(mode="after")
    def fresh_plan(self):
        if self.plan.executor != 'demo':
            raise ValueError('真实采集请使用经过范围预检的 /collections 接口')
        if self.plan.status != "draft" or self.plan.elapsed != 0:
            raise ValueError("Only a draft plan can create a server run")
        if any(s.status != "pending" or s.elapsed != 0 for s in self.plan.steps):
            raise ValueError("Submitted steps must be pending")
        return self


class Command(Contract):
    requestId: UUID
    expectedVersion: int = Field(ge=1)
    action: Literal["pause", "resume", "cancel", "configure", "evidence", "retry"]
    stepId: str | None = Field(default=None, max_length=50)
    choice: Literal["agent", "manual", "reuse", "skip"] | None = None
    reason: str = Field(default="", max_length=1000)
    evidence: dict | None = None


class RunView(Contract):
    id: UUID
    conversationId: UUID
    title: str
    revision: int
    createdAt: datetime
    plan: ExecutionPlan
    topology: TopologyView | None = None
    collection: CollectionView | None = None
    inventory: InventoryView | None = None


class CommandReply(Contract):
    run: RunView
    appliedVersion: int
    replayed: bool


class WorkerStatus(Contract):
    online: bool
    lastSeenAt: datetime | None
