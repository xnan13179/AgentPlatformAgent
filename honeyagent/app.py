import asyncio
import hmac
import json
import os
import platform
from contextlib import asynccontextmanager
from uuid import UUID
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from .contracts import CreateRun, Command, RunView, CommandReply, WorkerStatus
from .store import Store, Conflict, Missing
from .observations import ObservationInput, AnalysisRetry, ObservationPreview
from .collection import CollectionInput, preview
from .configuration import load_local_settings
from .windows_inventory import InventoryInput, preview_inventory
from .agent_routes import attach_agent_routes
from fastapi.exceptions import RequestValidationError


def create_app(database_url=None, token=None):
    if database_url is None and token is None:
        load_local_settings()
    token = token or os.environ.get("HONEYAGENT_DEV_TOKEN", "")
    if len(token) < 24:
        raise RuntimeError("HONEYAGENT_DEV_TOKEN must contain at least 24 random characters")
    store = Store(database_url or os.environ.get("DATABASE_URL", "sqlite:///.local/control-plane.db"))

    @asynccontextmanager
    async def lifespan(_):
        yield
        store.close()

    app = FastAPI(title="AgentPlatformServer", version="0.7.0", lifespan=lifespan,
                  description="Development C/S control plane with demo runs, scoped TCP collection and optional batch model analysis.")
    app.state.store = store
    app.add_middleware(CORSMiddleware, allow_origins=["http://127.0.0.1:5181", "null"],
                       allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type", "Last-Event-ID"])

    def authorized(authorization: str = Header(default="")):
        if not hmac.compare_digest(authorization, "Bearer " + token):
            raise HTTPException(401, "访问令牌无效")

    attach_agent_routes(app, store, authorized)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_, exc):
        # Validation responses must never echo submitted credentials or raw evidence.
        return JSONResponse(status_code=422, content={'detail': [
            {'loc': list(error['loc']), 'msg': error['msg'], 'type': error['type']}
            for error in exc.errors()[:10]]})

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
        return {"status": "ok", "version": "0.7.0", "executors": ["demo", "tcp-connect", "windows-agent", *(['windows-local'] if platform.system() == 'Windows' else [])], "mode": "development"}

    @app.get("/api/v1/worker", dependencies=[Depends(authorized)], response_model=WorkerStatus)
    def worker():
        return store.worker_status()

    @app.post('/api/v1/collections/preview', dependencies=[Depends(authorized)])
    def collection_preview(body: CollectionInput):
        return preview(body)

    @app.post('/api/v1/inventories/preview', dependencies=[Depends(authorized)])
    def inventory_preview(body: InventoryInput):
        return preview_inventory(body)

    @app.post('/api/v1/inventories', dependencies=[Depends(authorized)], response_model=RunView, response_model_exclude_none=True)
    def create_inventory(body: InventoryInput):
        return store.create_inventory(body)

    @app.post('/api/v1/collections', dependencies=[Depends(authorized)], response_model=RunView, response_model_exclude_none=True)
    def create_collection(body: CollectionInput):
        return store.create_collection(body)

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

    @app.post("/api/v1/runs/{identifier}/observations/preview", dependencies=[Depends(authorized)], response_model=ObservationPreview)
    def preview_observations(identifier: UUID, body: ObservationInput):
        return store.preview_observation(str(identifier), body)

    @app.post("/api/v1/runs/{identifier}/observations", dependencies=[Depends(authorized)], response_model=RunView, response_model_exclude_none=True)
    def observations(identifier: UUID, body: ObservationInput):
        return store.ingest(str(identifier), body)

    @app.post("/api/v1/runs/{identifier}/observations/{batch_id}/retry", dependencies=[Depends(authorized)], response_model=RunView, response_model_exclude_none=True)
    def retry_analysis(identifier: UUID, batch_id: UUID, body: AnalysisRetry):
        return store.retry_analysis(str(identifier), str(batch_id), body)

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
