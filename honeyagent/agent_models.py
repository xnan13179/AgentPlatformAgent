"""Versioned, bounded agent protocol. No arbitrary shell commands or model keys."""
from datetime import datetime
from typing import Literal
from uuid import UUID
from pydantic import Field, model_validator
from .plan_models import Contract
from .windows_inventory import InventoryInput


class AgentCreate(Contract):
    requestId: UUID
    name: str = Field(min_length=1, max_length=80, pattern=r'^[^\x00-\x1f]+$')
    targets: list[str] = Field(min_length=1, max_length=64)
    enrollmentSecret: str = Field(pattern=r'^[a-f0-9]{64}$', repr=False)


class AgentRegister(Contract):
    enrollmentSecret: str = Field(pattern=r'^[a-f0-9]{64}$', repr=False)
    agentSecret: str = Field(pattern=r'^[a-f0-9]{64}$', repr=False)
    hostname: str = Field(min_length=1, max_length=80, pattern=r'^[^\x00-\x1f]+$')
    version: Literal['0.1.0']
    platform: Literal['windows']
    capabilities: list[Literal['windows-inventory-v1']] = Field(min_length=1, max_length=1)


class AgentView(Contract):
    id: UUID
    name: str
    targets: list[str]
    status: Literal['pending', 'expired', 'online', 'offline', 'revoked']
    hostname: str
    version: str
    lastSeenAt: str | None
    enrollmentExpiresAt: str
    capabilities: list[str]


class AgentInventoryInput(InventoryInput):
    agentId: UUID


class AgentCommand(Contract):
    id: UUID
    runId: UUID
    action: Literal['windows-inventory-v1']
    stepId: Literal['discovery', 'services', 'connections']
    attempt: int = Field(ge=1, le=3)
    targets: list[str] = Field(min_length=1, max_length=64)
    interfaces: list[dict] = Field(max_length=500)
    expiresAt: str


class AgentPoll(Contract):
    command: AgentCommand | None


class AgentResult(Contract):
    commandId: UUID
    observedAt: datetime
    outcome: Literal['completed', 'failed']
    rows: list[dict] = Field(default_factory=list, max_length=500)
    omitted: int = Field(default=0, ge=0, le=500)
    errorCode: Literal['', 'timeout', 'read_failed', 'unsupported', 'interrupted', 'invalid_output'] = ''

    @model_validator(mode='after')
    def consistent(self):
        if len(self.rows) + self.omitted > 500:
            raise ValueError('单步表项不能超过 500 条')
        if (self.outcome == 'completed') != (self.errorCode == ''):
            raise ValueError('结果状态与错误代码不一致')
        if self.outcome == 'failed' and (self.rows or self.omitted):
            raise ValueError('失败结果不能携带表项')
        if self.observedAt.tzinfo is None:
            raise ValueError('采集时间必须带时区')
        return self


class AgentAck(Contract):
    accepted: Literal[True] = True
    replayed: bool


class AgentDenied(Exception):
    pass


class AgentCommandGone(Exception):
    pass
