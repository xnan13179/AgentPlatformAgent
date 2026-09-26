"""Operator endpoints and isolated agent credentials; no shared dev token on agents."""
from uuid import UUID
from fastapi import Depends, Header, HTTPException, Request
from .agent_models import (AgentCreate, AgentRegister, AgentView, AgentInventoryInput,
                           AgentPoll, AgentResult, AgentAck, AgentDenied, AgentCommandGone)
from .contracts import RunView


def attach_agent_routes(app, store, authorized):
    def agent_transport(request: Request, authorization: str = Header(default='')):
        # HTTP is only for same-machine development. Remote transport must terminate TLS.
        if request.url.scheme != 'https' and (not request.client or request.client.host not in ['127.0.0.1', '::1']):
            raise HTTPException(400, '远端 Agent 需要 HTTPS')
        return authorization.removeprefix('Bearer ') if authorization.startswith('Bearer ') else ''

    @app.exception_handler(AgentDenied)
    async def denied(_, exc):
        from fastapi.responses import JSONResponse
        return JSONResponse(status_code=401, content={'detail': 'Agent 身份无效、接入码过期或已撤销'})

    @app.exception_handler(AgentCommandGone)
    async def command_gone(_, exc):
        from fastapi.responses import JSONResponse
        return JSONResponse(status_code=410, content={'detail': '命令已过期或取消，结果未接收；保留本机回执供核对'})

    @app.get('/api/v1/agents', dependencies=[Depends(authorized)], response_model=list[AgentView])
    def agents():
        return store.list_agents()

    @app.post('/api/v1/agents', dependencies=[Depends(authorized)], response_model=AgentView)
    def create(body: AgentCreate):
        return store.create_agent(body)

    @app.post('/api/v1/agents/{identifier}/revoke', dependencies=[Depends(authorized)], response_model=AgentView)
    def revoke(identifier: UUID):
        return store.revoke_agent(str(identifier))

    @app.post('/api/v1/agent-inventories/preview', dependencies=[Depends(authorized)])
    def preview(body: AgentInventoryInput):
        return store.preview_agent_inventory(body)

    @app.post('/api/v1/agent-inventories', dependencies=[Depends(authorized)], response_model=RunView, response_model_exclude_none=True)
    def create_inventory(body: AgentInventoryInput):
        return store.create_agent_inventory(body)

    @app.post('/agent-protocol/v1/agents/{identifier}/register', dependencies=[Depends(agent_transport)], response_model=AgentView)
    def register(identifier: UUID, body: AgentRegister):
        return store.register_agent(str(identifier), body)

    @app.post('/agent-protocol/v1/agents/{identifier}/heartbeat', response_model=AgentView)
    def heartbeat(identifier: UUID, token=Depends(agent_transport)):
        return store.heartbeat_agent(str(identifier), token)

    @app.post('/agent-protocol/v1/agents/{identifier}/poll', response_model=AgentPoll)
    def poll(identifier: UUID, token=Depends(agent_transport)):
        return store.poll_agent(str(identifier), token)

    @app.post('/agent-protocol/v1/agents/{identifier}/results', response_model=AgentAck)
    def result(identifier: UUID, body: AgentResult, token=Depends(agent_transport)):
        return store.agent_result(str(identifier), token, body)
