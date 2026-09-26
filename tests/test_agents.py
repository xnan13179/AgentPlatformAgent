"""Synthetic protocol acceptance. No real probes, credentials or Windows commands."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
from secrets import token_hex
from uuid import uuid4
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, func
from honeyagent.app import create_app
from honeyagent.store import Store, Agent, AgentCommandRow, InventoryRun, ObservationBatch, Conflict
from honeyagent.agent_models import AgentResult
from honeyagent.windows_inventory import QUERIES
from inventory_fixtures import ROWS


@pytest.fixture
def environment(tmp_path, monkeypatch):
    monkeypatch.setenv('HONEYAGENT_ALLOWED_CIDRS', '192.0.2.0/24')
    token = token_hex(32)
    url = 'sqlite:///' + (tmp_path / 'agent.db').as_posix()
    app = create_app(url, token)
    clock = [1700000000.0]
    app.state.store.clock = lambda: clock[0]
    with TestClient(app, base_url='http://127.0.0.1', client=('127.0.0.1', 50000)) as client:
        client.headers['Authorization'] = 'Bearer ' + token
        yield client, app.state.store, clock, url


def provision(client):
    identity, enrollment, secret = str(uuid4()), token_hex(32), token_hex(32)
    body = {'requestId': identity, 'name': 'Synthetic Windows', 'targets': ['192.0.2.10', '192.0.2.1'], 'enrollmentSecret': enrollment}
    created = client.post('/api/v1/agents', json=body)
    assert created.status_code == 200, created.text
    assert created.json()['status'] == 'pending'
    register = {'enrollmentSecret': enrollment, 'agentSecret': secret, 'hostname': 'synthetic-agent',
                'version': '0.1.0', 'platform': 'windows', 'capabilities': ['windows-inventory-v1']}
    reply = client.post(path(identity, 'register'), json=register)
    assert reply.status_code == 200, reply.text
    return identity, secret, body, register


def path(identifier, action):
    return f'/agent-protocol/v1/agents/{identifier}/{action}'


def call(client, identity, secret, action, body=None):
    return client.post(path(identity, action), json=body or {}, headers={'Authorization': 'Bearer ' + secret})


def create_run(client, identity, **extra):
    body = {'requestId': str(uuid4()), 'conversationId': str(uuid4()), 'title': 'remote fixture',
            'targets': ['192.0.2.10', '192.0.2.1'], 'agentId': identity, **extra}
    response = client.post('/api/v1/agent-inventories', json=body)
    assert response.status_code == 200, response.text
    return response.json(), body


def result(command, clock, **extra):
    return {'commandId': command['id'], 'observedAt': datetime.fromtimestamp(clock[0], timezone.utc).isoformat(),
            'outcome': 'completed', 'rows': deepcopy(ROWS[command['stepId']]), **extra}


def control(client, store, run, action, **extra):
    return client.post('/api/v1/runs/' + run + '/commands', json={
        'requestId': str(uuid4()), 'expectedVersion': store.get(run)['revision'], 'action': action, **extra})


def test_identity_registration_replay_expiry_hashing_and_auth_separation(environment):
    client, store, clock, _ = environment
    identity, secret, create, register = provision(client)
    assert client.post('/api/v1/agents', json=create).status_code == 200
    assert client.post('/api/v1/agents', json={**create, 'name': 'different'}).status_code == 409
    assert client.post(path(identity, 'register'), json=register).status_code == 200
    assert client.post(path(identity, 'register'), json={**register, 'agentSecret': token_hex(32)}).status_code == 401
    assert client.get('/api/v1/agents', headers={'Authorization': 'Bearer ' + secret}).status_code == 401
    assert client.post(path(identity, 'poll'), json={}).status_code == 401  # admin credential is not an agent credential
    invalid = client.post(path(identity, 'register'), json={**register, 'hostname': '', 'private': secret})
    assert invalid.status_code == 422 and secret not in invalid.text
    with store.sessions() as db:
        persisted = json.dumps(db.get(Agent, identity).payload)
        assert secret not in persisted and create['enrollmentSecret'] not in persisted
    clock[0] += 31
    assert client.get('/api/v1/agents').json()[0]['status'] == 'offline'
    assert call(client, identity, secret, 'heartbeat').json()['status'] == 'online'
    pending = {**create, 'requestId': str(uuid4())}
    assert client.post('/api/v1/agents', json=pending).status_code == 200
    clock[0] += 901
    assert client.post(path(pending['requestId'], 'register'), json=register).status_code == 401


def test_preview_scope_idempotency_and_local_worker_cannot_execute_remote(environment, monkeypatch):
    client, store, _, _ = environment
    identity, secret, _, _ = provision(client)
    run, body = create_run(client, identity)
    assert client.post('/api/v1/agent-inventories', json=body).json()['id'] == run['id']
    assert client.post('/api/v1/agent-inventories', json={**body, 'title': 'changed'}).status_code == 409
    before = store.get(run['id'])
    assert client.post('/api/v1/agent-inventories/preview', json=body).status_code == 200
    assert store.get(run['id']) == before
    for targets in [['192.0.2.2'], ['198.51.100.1'], ['192.0.2.0/24']]:
        assert client.post('/api/v1/agent-inventories/preview', json={**body, 'targets': targets}).status_code == 422
    monkeypatch.setattr('honeyagent.inventory_store.platform.node', lambda: 'synthetic-agent')
    assert not store.inventory_once(lambda _: pytest.fail('local collector must not execute remote inventory'))
    assert before['plan']['executor'] == 'windows-agent'
    assert before['inventory']['agentId'] == identity


def test_steps_replay_restart_and_atomic_observations(environment):
    client, store, clock, url = environment
    identity, secret, _, _ = provision(client)
    run, _ = create_run(client, identity)
    second = Store(url, clock=lambda: clock[0])
    try:
        for index, stage in enumerate(['discovery', 'services', 'connections']):
            command = call(client, identity, secret, 'poll').json()['command']
            assert command['stepId'] == stage
            assert second.poll_agent(identity, secret)['command'] == command
            body = result(command, clock)
            response = call(client, identity, secret, 'results', body)
            assert response.status_code == 200, response.text
            assert second.agent_result(identity, secret, AgentResult(**body)) == {'accepted': True, 'replayed': True}
            changed = {**body, 'omitted': 1}
            assert call(client, identity, secret, 'results', changed).status_code == 409
            current = second.get(run['id'])
            assert current['inventory']['processed'] == index + 1
            assert len(current['topology']['batches']) == index + 1
        final = store.get(run['id'])
        assert final['inventory']['status'] == 'completed'
        assert len(final['topology']['raw']['assets']) == 2
        assert len(final['topology']['raw']['routes']) == 1
        assert final['topology']['raw']['neighbors'] == []
        assert len(final['topology']['raw']['arp']) == 1
        assert call(client, identity, secret, 'poll').json()['command'] is None
        assert [e['type'] for e in final['plan']['events']].count('inventory.step_saved') == 3
    finally:
        second.close()


def test_paused_inflight_saved_cancel_fences_late_result(environment):
    client, store, clock, _ = environment
    identity, secret, _, _ = provision(client)
    run, _ = create_run(client, identity)
    c = call(client, identity, secret, 'poll').json()['command']
    assert control(client, store, run['id'], 'pause').status_code == 200
    assert call(client, identity, secret, 'results', result(c, clock)).status_code == 200
    assert call(client, identity, secret, 'poll').json()['command'] is None
    assert store.get(run['id'])['inventory']['status'] == 'paused'
    assert control(client, store, run['id'], 'resume').status_code == 200
    c = call(client, identity, secret, 'poll').json()['command']
    assert control(client, store, run['id'], 'cancel').status_code == 200
    assert call(client, identity, secret, 'results', result(c, clock)).status_code == 410
    assert call(client, identity, secret, 'poll').json()['command'] is None
    assert store.get(run['id'])['inventory']['processed'] == 1


def test_lost_lease_and_retry_never_replace_saved_step(environment):
    client, store, clock, _ = environment
    identity, secret, _, _ = provision(client)
    run, _ = create_run(client, identity)
    c = call(client, identity, secret, 'poll').json()['command']
    assert call(client, identity, secret, 'results', result(c, clock)).status_code == 200
    lost = call(client, identity, secret, 'poll').json()['command']
    clock[0] += 61
    store.expire_agent_commands()
    current = store.get(run['id'])
    assert current['inventory']['steps'][1]['status'] == 'failed'
    assert '超时' in current['inventory']['steps'][1]['error']
    assert call(client, identity, secret, 'results', result(lost, clock)).status_code == 410
    assert control(client, store, run['id'], 'retry', stepId='services').status_code == 200
    retry = call(client, identity, secret, 'poll').json()['command']
    assert retry['id'] != lost['id'] and retry['attempt'] == 2
    assert call(client, identity, secret, 'results', result(retry, clock)).status_code == 200
    assert store.get(run['id'])['inventory']['steps'][0]['attempts'] == 1
    assert len(store.get(run['id'])['topology']['batches']) == 2


def test_other_agent_and_revocation_cannot_accept_command(environment):
    client, store, clock, _ = environment
    identity, secret, _, _ = provision(client)
    other, other_secret, _, _ = provision(client)
    run, _ = create_run(client, identity)
    c = call(client, identity, secret, 'poll').json()['command']
    assert call(client, other, other_secret, 'results', result(c, clock)).status_code == 401
    assert call(client, other, other_secret, 'poll').json()['command'] is None
    revoked = client.post('/api/v1/agents/' + identity + '/revoke')
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()['status'] == 'revoked'
    for action, body in [('poll', {}), ('heartbeat', {}), ('results', result(c, clock))]:
        assert call(client, identity, secret, action, body).status_code == 401
    final = store.get(run['id'])
    assert final['plan']['status'] == 'paused'
    assert final['inventory']['steps'][0]['status'] == 'failed'
    assert final['topology']['batches'] == []


def test_scope_rechecked_and_invalid_result_not_partially_saved(environment, monkeypatch):
    client, store, clock, _ = environment
    identity, secret, _, _ = provision(client)
    run, _ = create_run(client, identity)
    c = call(client, identity, secret, 'poll').json()['command']
    body = result(c, clock)
    assert call(client, identity, secret, 'results', {**body, 'omitted': 500}).status_code == 422
    assert call(client, identity, secret, 'results', {**body, 'observedAt': '2020-01-01T00:00:00Z'}).status_code == 422
    monkeypatch.setenv('HONEYAGENT_ALLOWED_CIDRS', '')
    assert call(client, identity, secret, 'results', body).status_code == 422
    assert store.get(run['id'])['topology']['batches'] == []
    monkeypatch.setenv('HONEYAGENT_ALLOWED_CIDRS', '192.0.2.0/24')
    body['rows'].append({**ROWS['discovery'][0], 'ip': '198.51.100.1'})
    assert call(client, identity, secret, 'results', body).status_code == 200
    final = store.get(run['id'])
    assert '198.51.100.1' not in json.dumps(final)
    assert final['inventory']['steps'][0]['omitted'] == 1


def test_concurrent_polls_single_claim_and_agent_no_admin_read(environment):
    client, store, _, _ = environment
    identity, secret, _, _ = provision(client)
    run, _ = create_run(client, identity)
    create_run(client, identity)
    def poll(_):
        for _ in range(3):
            try:
                return store.poll_agent(identity, secret)
            except Conflict:
                continue
        pytest.fail('poll did not recover from version conflict')
    with ThreadPoolExecutor(max_workers=2) as pool:
        replies = list(pool.map(poll, range(2)))
    assert replies[0]['command']['id'] == replies[1]['command']['id']
    with store.sessions() as db:
        assert db.scalar(select(func.count()).select_from(AgentCommandRow).where(AgentCommandRow.status == 'issued')) == 1
    assert client.get('/api/v1/runs/' + run['id'], headers={'Authorization': 'Bearer ' + secret}).status_code == 401


def test_remote_http_refused_and_embedded_queries_match(environment):
    client, _, _, _ = environment
    identity, secret, _, _ = provision(client)
    with TestClient(client.app, base_url='http://192.0.2.20', client=('192.0.2.30', 50000)) as remote:
        assert call(remote, identity, secret, 'poll').status_code == 400
    assert json.loads((Path(__file__).parents[1] / 'agent/queries.json').read_text()) == QUERIES
