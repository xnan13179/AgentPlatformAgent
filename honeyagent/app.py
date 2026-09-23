import asyncio
import hmac
import json
import os
from contextlib import asynccontextmanager
from uuid import UUID
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from .contracts import CreateRun, Command, RunView, CommandReply, WorkerStatus
from .store import Store, Conflict, Missing


def create_app(database_url=None, token=None):
    token = token or os.environ.get("HONEYAGENT_DEV_TOKEN", "")
    if len(token) < 24:
        raise RuntimeError("HONEYAGENT_DEV_TOKEN must contain at least 24 random characters")
    store = Store(database_url or os.environ.get("DATABASE_URL", "sqlite:///.local/control-plane.db"))

    @asynccontextmanager
    async def lifespan(_):
        yield
        store.close()

    app = FastAPI(title="AgentPlatformServer", version="0.6.0", lifespan=lifespan,
                  description="Development C/S control plane with a durable demo executor; no real scanning or deployment.")
    app.state.store = store
    app.add_middleware(CORSMiddleware, allow_origins=["http://127.0.0.1:5181", "null"],
                       allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type", "Last-Event-ID"])

    def authorized(authorization: str = Header(default="")):
        if not hmac.compare_digest(authorization, "Bearer " + token):
            raise HTTPException(401, "访问令牌无效")

    @app.exception_handler(Conflict)
    async def conflict(_, exc):
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.exception_handler(Missing)
    async def missing(_, exc):
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(ValueError)
    async def invalid(_, exc):
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    @app.middleware("http")
    async def bounded_body(request, call_next):
        if request.method == "POST":
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > 2 * 1024 * 1024:
                    return JSONResponse(status_code=413, content={"detail": "请求不能超过 2 MB"})
            request._body = bytes(body)
        return await call_next(request)

    @app.get("/health")
    def health():
        return {"status": "ok", "version": "0.6.0", "executor": "durable-demo", "mode": "development"}

    @app.get("/api/v1/worker", dependencies=[Depends(authorized)], response_model=WorkerStatus)
    def worker():
        return store.worker_status()

    @app.post("/api/v1/runs", dependencies=[Depends(authorized)], response_model=RunView, response_model_exclude_none=True)
    def create_run(body: CreateRun):
        return store.create(body)

    @app.get("/api/v1/runs", dependencies=[Depends(authorized)], response_model=list[RunView], response_model_exclude_none=True)
    def list_runs(conversationId: UUID):
        return store.list(str(conversationId))

    @app.get("/api/v1/runs/{identifier}", dependencies=[Depends(authorized)], response_model=RunView, response_model_exclude_none=True)
    def get_run(identifier: UUID):
        return store.get(str(identifier))

    @app.post("/api/v1/runs/{identifier}/commands", dependencies=[Depends(authorized)], response_model=CommandReply, response_model_exclude_none=True)
    def command(identifier: UUID, body: Command):
        return store.command(str(identifier), body)

    @app.get("/api/v1/runs/{identifier}/events", dependencies=[Depends(authorized)])
    async def events(identifier: UUID, request: Request, after: int = Query(0, ge=0), follow: bool = True,
                     last_event_id: str | None = Header(default=None)):
        if last_event_id is not None:
            if not last_event_id.isdigit():
                raise HTTPException(400, "Last-Event-ID must be a non-negative integer")
            after = max(after, int(last_event_id))
        store.get(str(identifier))

        async def generate():
            cursor = after
            while True:
                batch = await asyncio.to_thread(store.events, str(identifier), cursor)
                for item in batch:
                    cursor = item["sequence"]
                    yield f"id: {cursor}\nevent: run.event\ndata: {json.dumps(item, ensure_ascii=False)}\n\n"
                if await request.is_disconnected():
                    break
                if len(batch) == 100:
                    continue
                if not follow:
                    break
                yield ": heartbeat\n\n"
                await asyncio.sleep(1)
        return StreamingResponse(generate(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
    return app
