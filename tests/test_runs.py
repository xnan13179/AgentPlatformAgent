from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import time
from uuid import uuid4
import pytest
from fastapi.testclient import TestClient
from honeyagent.app import create_app
from honeyagent.store import Store

TOKEN = "test-token-only-not-a-live-credential"
HEADERS = {"Authorization": "Bearer " + TOKEN}
DEFINITIONS = [("discovery", []), ("services", ["discovery"]), ("connections", ["discovery"]),
               ("risks", ["services"]), ("placement", ["connections", "risks"]), ("report", ["placement"])]


def draft():
    return {"conversationId": str(uuid4()), "title": "synthetic task", "plan": {
        "schemaVersion": 1, "id": str(uuid4()), "version": 1, "mode": "collaborative", "status": "draft",
        "scope": ["192.0.2.10"], "duration": 90, "elapsed": 0, "startedAt": "", "executor": "demo",
        "steps": [{"id": key, "title": key, "dependsOn": deps, "choice": "agent", "status": "pending", "elapsed": 0, "reason": ""} for key, deps in DEFINITIONS],
        "events": [], "evidence": []}}


@pytest.fixture
def setup(tmp_path):
    url = "sqlite:///" + (tmp_path / "runs.db").as_posix()
    clock = [time.time()]
    app = create_app(url, TOKEN)
    app.state.store.clock = lambda: clock[0]
    with TestClient(app, headers=HEADERS) as client:
        yield client, app.state.store, clock, url


def create(client, body=None):
    response = client.post("/api/v1/runs", json=body or draft())
    assert response.status_code == 200, response.text
    return response.json()


def action(client, run, kind, **extra):
    return client.post(f"/api/v1/runs/{run['id']}/commands", json={"requestId": str(uuid4()), "expectedVersion": run["revision"], "action": kind, **extra})


def advance(store, clock, seconds):
    for _ in range(seconds):
        clock[0] += 1
        store.work_once("test-worker")


def test_tasks_survive_api_and_worker_restarts_with_event_replay(tmp_path):
    url = "sqlite:///" + (tmp_path / "restart.db").as_posix()
    at = time.time()
    app = create_app(url, TOKEN)
    app.state.store.clock = lambda: at
    with TestClient(app, headers=HEADERS) as client:
        run = create(client)
    # No API/client exists while a separate worker store advances the task.
    worker = Store(url, clock=lambda: at + 2)
    assert worker.work_once("worker-a") == 1
    worker.close()
    worker = Store(url, clock=lambda: at + 120)
    worker.work_once("worker-b")
    worker.close()
    with TestClient(create_app(url, TOKEN), headers=HEADERS) as client:
        saved = client.get(f"/api/v1/runs/{run['id']}").json()
        assert saved["plan"]["elapsed"] == 4  # offline time was not counted as work
        assert saved["plan"]["status"] == "running"
        events = client.get(f"/api/v1/runs/{run['id']}/events?after=0&follow=false").text
        assert "worker.resumed" in events
        assert "id: 1\n" in events
        after = saved["plan"]["events"][-1]["sequence"]
        assert client.get(f"/api/v1/runs/{run['id']}/events?follow=false", headers={"Last-Event-ID": str(after)}).text == ""


def test_auth_idempotency_and_version_conflicts(setup):
    client, store, clock, _ = setup
    body = draft()
    assert client.post("/api/v1/runs", json=body, headers={"Authorization": ""}).status_code == 401
    run = create(client, body)
    assert create(client, body)["id"] == run["id"]
    body["title"] = "changed intent"
    assert client.post("/api/v1/runs", json=body).status_code == 409
    advance(store, clock, 2)
    assert action(client, run, "pause").status_code == 409
    run = store.get(run["id"])
    command = {"requestId": str(uuid4()), "expectedVersion": run["revision"], "action": "pause"}
    first = client.post(f"/api/v1/runs/{run['id']}/commands", json=command).json()
    again = client.post(f"/api/v1/runs/{run['id']}/commands", json=command).json()
    assert again["replayed"] and first["appliedVersion"] == again["appliedVersion"]
    assert len(first["run"]["plan"]["events"]) == len(again["run"]["plan"]["events"])
    command["action"] = "cancel"
    assert client.post(f"/api/v1/runs/{run['id']}/commands", json=command).status_code == 409
    advance(store, clock, 10)
    assert store.get(run["id"])["plan"]["elapsed"] == 2


def test_manual_handoff_independent_steps_and_skips_remain_distinct(setup):
    client, store, clock, _ = setup
    body = draft()
    body["plan"]["steps"][1]["choice"] = "manual"
    body["plan"]["steps"][3].update(choice="skip", reason="Owner excluded this step")
    run = create(client, body)
    advance(store, clock, 15)
    plan = store.get(run["id"])["plan"]
    assert plan["steps"][1]["status"] == "waiting_manual"
    assert plan["steps"][2]["status"] == "running"
    advance(store, clock, 15)
    run = store.get(run["id"])
    assert run["plan"]["status"] == "waiting_manual"
    evidence = {"kind": "services", "targets": ["192.0.2.10"], "source": "Operator", "summary": "Recorded ports",
                "observedAt": datetime.fromtimestamp(clock[0], timezone.utc).isoformat(), "records": [{"target": "192.0.2.10", "ports": [22]}]}
    assert action(client, run, "evidence", stepId="services", evidence={**evidence, "targets": []}).status_code == 422
    assert action(client, run, "evidence", stepId="services", evidence=evidence).status_code == 200
    advance(store, clock, 30)
    plan = store.get(run["id"])["plan"]
    assert plan["status"] == "completed"
    assert plan["steps"][1]["status"] == "reported"
    assert plan["steps"][3]["status"] == "skipped"
    assert plan["evidence"][0]["verified"] is False
    assert action(client, store.get(run["id"]), "resume").status_code == 422


def test_two_workers_do_not_advance_same_interval_twice(setup):
    client, store, clock, url = setup
    run = create(client)
    clock[0] += 2
    second = Store(url, clock=lambda: clock[0])
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda pair: pair[0].work_once(pair[1]), [(store, "a"), (second, "b")]))
    assert sum(results) == 1
    assert store.get(run["id"])["plan"]["elapsed"] == 2
    second.close()


def test_validation_cancel_and_task_isolation(setup):
    client, store, clock, _ = setup
    body = draft()
    body["plan"]["steps"][0]["choice"] = "skip"
    assert client.post("/api/v1/runs", json=body).status_code == 422
    body = draft()
    body["plan"]["executor"] = "shell"
    assert client.post("/api/v1/runs", json=body).status_code == 422
    a, b = create(client), create(client)
    assert action(client, a, "cancel").status_code == 200
    advance(store, clock, 5)
    assert store.get(a["id"])["plan"]["status"] == "cancelled"
    assert store.get(a["id"])["plan"]["elapsed"] == 0
    assert store.get(b["id"])["plan"]["elapsed"] == 5
    assert client.get("/api/v1/worker").json()["online"]
    assert client.post("/api/v1/runs", content=b"x" * (2 * 1024 * 1024 + 1)).status_code == 413


def test_pause_configure_and_untrusted_evidence_never_crash_api(setup):
    client, store, clock, _ = setup
    run = create(client)
    assert action(client, run, "configure", stepId="services", choice="manual").status_code == 422
    paused = action(client, run, "pause").json()["run"]
    changed = action(client, paused, "configure", stepId="services", choice="manual").json()["run"]
    evidence = {"kind": "services", "targets": ["192.0.2.10"], "source": "operator", "summary": "ports observed",
                "observedAt": datetime.fromtimestamp(clock[0], timezone.utc).isoformat(), "records": [{"target": "192.0.2.10", "ports": [22]}]}
    for bad in ({"targets": [{}]}, {"observedAt": 123}, {"observedAt": "2020-01-01T00:00:00Z"}, {"records": [{"target": "192.0.2.10", "ports": [True]}]}):
        assert action(client, changed, "evidence", stepId="services", evidence={**evidence, **bad}).status_code == 422
    supplied = action(client, changed, "evidence", stepId="services", evidence=evidence).json()["run"]
    assert supplied["plan"]["status"] == "paused"
    assert action(client, supplied, "resume").status_code == 200
    advance(store, clock, 15)
    assert store.get(run["id"])["plan"]["steps"][1]["status"] == "reported"
