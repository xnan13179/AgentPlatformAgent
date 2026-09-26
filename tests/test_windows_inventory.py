import json
from copy import deepcopy
from types import SimpleNamespace
from uuid import uuid4
from ipaddress import IPv4Network
import pytest
from sqlalchemy import select, func
from test_runs import setup
from honeyagent.store import Store, InventoryRun, Run
from honeyagent.windows_inventory import normalize_stage, read_windows_stage

NETWORKS = [IPv4Network('192.0.2.0/24')]
from inventory_fixtures import ROWS


@pytest.fixture(autouse=True)
def windows(monkeypatch):
    monkeypatch.setattr('honeyagent.windows_inventory.platform.system', lambda: 'Windows')
    monkeypatch.setattr('honeyagent.windows_inventory.platform.node', lambda: 'fixture-windows')
    monkeypatch.setenv('HONEYAGENT_ALLOWED_CIDRS', '192.0.2.0/24')


def request(**extra):
    return {'requestId': str(uuid4()), 'conversationId': str(uuid4()), 'title': 'synthetic inventory',
            'targets': ['192.0.2.10', '192.0.2.1'], **extra}


def create(client):
    body = request()
    response = client.post('/api/v1/inventories', json=body)
    assert response.status_code == 200, response.text
    return response.json(), body


def command(client, store, identifier, action, **extra):
    return client.post('/api/v1/runs/' + identifier + '/commands', json={
        'requestId': str(uuid4()), 'expectedVersion': store.get(identifier)['revision'], 'action': action, **extra})


def test_preflight_has_no_side_effects_and_creation_is_scoped_idempotent(setup, monkeypatch):
    client, store, _, _ = setup
    body = request()
    assert 'windows-local' in client.get('/health').json()['executors']
    assert client.post('/api/v1/inventories/preview', json=body).status_code == 200
    with store.sessions() as db:
        assert db.scalar(select(func.count()).select_from(InventoryRun)) == 0
    run, body = create(client)
    assert client.post('/api/v1/inventories', json=body).json()['id'] == run['id']
    assert client.post('/api/v1/inventories', json={**body, 'targets': ['192.0.2.11']}).status_code == 409
    for targets in [['example.com'], ['192.0.2.0/24'], ['198.51.100.1']]:
        assert client.post('/api/v1/inventories/preview', json=request(targets=targets)).status_code == 422
    monkeypatch.setattr('honeyagent.windows_inventory.platform.system', lambda: 'Linux')
    assert 'windows-local' not in client.get('/health').json()['executors']
    assert client.post('/api/v1/inventories/preview', json=request()).status_code == 422


def test_each_step_persists_before_analysis_and_restart_continues_next_step(setup):
    client, store, clock, url = setup
    run, _ = create(client)
    store.work_once('demo-worker')
    assert store.get(run['id'])['inventory']['processed'] == 0
    calls = []
    def collect(stage):
        calls.append(stage)
        return deepcopy(ROWS[stage])
    assert store.inventory_once(collect, NETWORKS)
    first = store.get(run['id'])
    assert first['inventory']['processed'] == 1
    assert len(first['topology']['raw']['assets']) == 1
    assert first['topology']['batches'][0]['status'] == 'pending'
    assert first['plan']['executor'] == 'windows-local'
    restarted = Store(url, clock=lambda: clock[0])
    try:
        assert restarted.inventory_once(collect, NETWORKS)
        assert restarted.inventory_once(collect, NETWORKS)
        final = client.get('/api/v1/runs/' + run['id']).json()
        assert final['inventory']['status'] == 'completed'
        assert final['inventory']['processed'] == 3
        assert len(final['topology']['raw']['assets']) == 2
        assert len(final['topology']['raw']['routes']) == 1
        assert len(final['topology']['raw']['arp']) == 1
        assert final['topology']['raw']['neighbors'] == []
        assert final['topology']['raw']['flows'] == []
        assert final['plan']['steps'][3]['status'] == 'skipped'
        assert calls == ['discovery', 'services', 'connections']
        types = [e['type'] for e in final['plan']['events']]
        assert types.count('inventory.step_started') == types.count('inventory.step_saved') == 3
        assert types[-1] == 'inventory.finished'
    finally:
        restarted.close()


def test_failed_step_retry_preserves_other_results_and_is_idempotent(setup):
    client, store, _, _ = setup
    run, _ = create(client)
    calls = []
    def collect(stage):
        calls.append(stage)
        if stage == 'services':
            raise RuntimeError('private process output must not be persisted')
        return deepcopy(ROWS[stage])
    for _ in range(3):
        store.inventory_once(collect, NETWORKS)
    before = store.get(run['id'])
    assert before['inventory']['status'] == 'partial'
    assert before['inventory']['steps'][1]['status'] == 'failed'
    assert 'private process' not in json.dumps(before)
    assert len(before['topology']['raw']['assets']) == 2
    response = command(client, store, run['id'], 'retry', stepId='services')
    assert response.status_code == 200
    replayed = client.post('/api/v1/runs/' + run['id'] + '/commands', json=json.loads(response.request.content))
    assert replayed.status_code == 200, replayed.text
    assert replayed.json()['replayed']
    assert store.inventory_once(lambda stage: deepcopy(ROWS[stage]), NETWORKS)
    after = store.get(run['id'])
    assert after['inventory']['status'] == 'completed'
    assert after['inventory']['steps'][1]['attempts'] == 2
    assert len(after['topology']['raw']['assets']) == 2
    assert len(after['topology']['batches']) == 3
    assert command(client, store, run['id'], 'retry', stepId='discovery').status_code == 422


def test_pause_cancel_scope_revocation_and_execution_host_fence(setup, monkeypatch):
    client, store, _, _ = setup
    run, _ = create(client)
    calls = []
    collect = lambda stage: calls.append(stage) or deepcopy(ROWS[stage])
    assert not store.inventory_once(collect, NETWORKS, host='different-host')
    assert command(client, store, run['id'], 'pause').status_code == 200
    assert not store.inventory_once(collect, NETWORKS)
    assert calls == []
    assert command(client, store, run['id'], 'resume').status_code == 200
    def cancelled(stage):
        assert command(client, store, run['id'], 'cancel').status_code == 200
        return deepcopy(ROWS[stage])
    assert not store.inventory_once(cancelled, NETWORKS)
    assert store.get(run['id'])['topology']['batches'] == []
    second, _ = create(client)
    def revoke(stage):
        monkeypatch.setenv('HONEYAGENT_ALLOWED_CIDRS', '')
        return deepcopy(ROWS[stage])
    store.inventory_once(revoke)
    assert store.get(second['id'])['topology']['batches'] == []


def test_expired_claim_records_failure_and_retry_is_bounded(setup):
    client, store, clock, _ = setup
    run, _ = create(client)
    def crash(stage):
        raise SystemExit('fixture loss')
    with pytest.raises(SystemExit):
        store.inventory_once(crash, NETWORKS)
    clock[0] += 21
    assert store.inventory_once(crash, NETWORKS)
    assert store.get(run['id'])['inventory']['steps'][0]['status'] == 'failed'
    for _ in range(2):
        assert command(client, store, run['id'], 'retry', stepId='discovery').status_code == 200
        store.inventory_once(lambda _: (_ for _ in ()).throw(ValueError()), NETWORKS)
    assert command(client, store, run['id'], 'retry', stepId='discovery').status_code == 422


def normalize(stage, rows, interfaces=None):
    return normalize_stage(stage, rows, ['192.0.2.10','192.0.2.1'], interfaces or [],
                           '398bf1bb-2be4-4277-811b-22f790921092', 1, '2026-09-26T00:00:00+00:00')


def test_normalization_filters_scope_unresolved_cache_and_ambiguous_interfaces():
    local = normalize('discovery', deepcopy(ROWS['discovery']))
    assert local['payload']['assets'][0]['mac'] == '021122334410'
    neighbors = deepcopy(ROWS['connections']) + [
        {**ROWS['connections'][0], 'ip': '198.51.100.10'},
        {**ROWS['connections'][0], 'state': 'Unreachable'},
        {**ROWS['connections'][0], 'mac': 'ff:ff:ff:ff:ff:ff'}]
    result = normalize('connections', neighbors, local['records'])
    assert result['omitted'] == 3
    assert result['payload']['arp'][0]['state'] == 'Stale'
    assert result['payload']['links'] == []
    assert 'mac' not in result['payload']['assets'][0]  # Keep conflicting mappings as evidence.
    duplicate = [*ROWS['discovery'], {**ROWS['discovery'][0], 'interface': 8}]
    assert normalize('discovery', duplicate)['payload'] is None
    aliases = [*local['records'], {**local['records'][0], 'ip': '192.0.2.1'}]
    assert normalize('connections', ROWS['connections'], aliases)['payload'] is None
    route = normalize('services', ROWS['services'], local['records'])
    assert route['payload']['assets'] == []
    assert route['payload']['routes'][0]['nextHop'] == '192.0.2.1'


def test_adapter_invokes_only_fixed_read_commands_and_bounds_process(monkeypatch):
    monkeypatch.setenv('SILICONFLOW_API_KEY', 'private-fixture-model-key')
    def runner(args, **kwargs):
        assert args[1:4] == ['-NoLogo','-NoProfile','-NonInteractive']
        assert 'Get-NetNeighbor' in args[-1]
        assert kwargs['timeout'] == 12
        assert 'SILICONFLOW_API_KEY' not in kwargs['env']
        return SimpleNamespace(returncode=0, stdout=json.dumps(ROWS['connections']).encode())
    assert read_windows_stage('connections', runner) == ROWS['connections']
    with pytest.raises(ValueError):
        read_windows_stage('user command', runner)
    for output in [b'{}', b'not json', b'x' * (256*1024+1)]:
        with pytest.raises(ValueError):
            read_windows_stage('discovery', lambda *a,**k: SimpleNamespace(returncode=0,stdout=output))


def test_timeout_is_visible_without_losing_prior_steps(setup):
    from honeyagent.windows_inventory import InventoryReadError
    client, store, _, _ = setup
    run, _ = create(client)
    store.inventory_once(lambda stage: deepcopy(ROWS[stage]), NETWORKS)
    def timed_out(stage):
        import subprocess
        return read_windows_stage(stage, lambda *a, **k: (_ for _ in ()).throw(subprocess.TimeoutExpired('fixed command', 12)))
    store.inventory_once(timed_out, NETWORKS)
    current = store.get(run['id'])
    assert '12 秒' in current['inventory']['steps'][1]['error']
    assert len(current['topology']['raw']['assets']) == 1
    assert current['inventory']['steps'][0]['status'] == 'completed'


def test_route_batches_are_scoped_and_old_batches_remain_replayable(setup):
    client, store, _, _ = setup
    run, _ = create(client)
    store.inventory_once(lambda stage: deepcopy(ROWS[stage]), NETWORKS)
    body = normalize('services', ROWS['services'], normalize('discovery', ROWS['discovery'])['records'])['payload']
    body['batchId'] = str(uuid4())
    body['observedAt'] = store.get(run['id'])['createdAt']
    base = '/api/v1/runs/' + run['id'] + '/observations'
    body['routes'][0]['nextHop'] = '198.51.100.2'
    assert client.post(base, json=body).status_code == 422
    body['routes'][0]['nextHop'] = '192.0.2.1'
    assert client.post(base + '/preview', json=body).status_code == 200
    assert client.post(base, json=body).status_code == 200
    assert client.post(base, json=body).status_code == 200
