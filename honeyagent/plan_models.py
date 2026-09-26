from datetime import datetime
from typing import Literal
from uuid import UUID
from pydantic import BaseModel, ConfigDict, Field, model_validator

class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")

class Step(Contract):
    id: Literal["discovery", "services", "connections", "risks", "placement", "report"]
    title: str = Field(min_length=1, max_length=100)
    dependsOn: list[str] = Field(max_length=6)
    choice: Literal["agent", "manual", "reuse", "skip"]
    status: Literal["pending", "running", "waiting_manual", "completed", "reused", "skipped", "reported", "failed"]
    elapsed: float = Field(ge=0, le=1800, allow_inf_nan=False)
    reason: str = Field(max_length=1000)
    evidenceId: str | None = None

class Evidence(Contract):
    id: str = Field(min_length=1, max_length=100)
    kind: str = Field(min_length=1, max_length=50)
    targets: list[str] = Field(min_length=1, max_length=300)
    observedAt: datetime
    source: str = Field(min_length=1, max_length=200)
    summary: str = Field(min_length=1, max_length=4000)
    records: list[dict] = Field(min_length=1, max_length=300)
    origin: Literal["imported", "manual"]
    verified: Literal[False]

class PlanEvent(Contract):
    id: str = Field(max_length=120)
    sequence: int = Field(ge=1)
    type: str = Field(max_length=100)
    stepId: str | None = None
    at: datetime
    text: str = Field(max_length=6000)

class ExecutionPlan(Contract):
    schemaVersion: Literal[1]
    id: UUID
    version: int = Field(ge=1)
    mode: Literal["automatic", "collaborative"]
    status: Literal["draft", "running", "paused", "waiting_manual", "completed", "cancelled"]
    scope: list[str] = Field(min_length=1, max_length=300)
    duration: Literal[90, 1800]
    elapsed: float = Field(ge=0, le=1800, allow_inf_nan=False)
    startedAt: str = Field(max_length=50)
    steps: list[Step] = Field(min_length=6, max_length=6)
    evidence: list[Evidence] = Field(max_length=60)
    events: list[PlanEvent] = Field(max_length=3000)
    executor: Literal["demo", "tcp-connect", "windows-local", "windows-agent"]

    @model_validator(mode="after")
    def validate_graph(self):
        expected = {"discovery": [], "services": ["discovery"], "connections": ["discovery"], "risks": ["services"], "placement": ["connections", "risks"], "report": ["placement"]}
        if [s.id for s in self.steps] != list(expected):
            raise ValueError("Step order and identities must match the versioned workflow")
        if len(set(self.scope)) != len(self.scope) or any(not x.strip() or len(x)>100 for x in self.scope):
            raise ValueError("Scope must contain unique, non-empty targets")
        if len({e.id for e in self.evidence}) != len(self.evidence):
            raise ValueError("Evidence identities must be unique")
        for step in self.steps:
            if step.dependsOn != expected[step.id]:
                raise ValueError("Dependencies do not match workflow v1")
            if step.choice == "skip" and not step.reason.strip():
                raise ValueError("Skipped steps require a reason")
            if step.evidenceId and not any(e.id == step.evidenceId and e.kind == step.id for e in self.evidence):
                raise ValueError("Missing or mismatched evidence reference")
        if [e.sequence for e in self.events] != list(range(1,len(self.events)+1)):
            raise ValueError("Event sequence must be contiguous")
        return self

class ConversationInput(Contract):
    id: UUID
    title: str = Field(min_length=1, max_length=100)

class SavePlan(Contract):
    expectedVersion: int = Field(ge=0)
    plan: ExecutionPlan
