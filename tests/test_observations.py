from datetime import datetime, timezone
from uuid import uuid4
import pytest
from test_runs import setup, create, draft
from honeyagent.store import Store


def batch(clock, **extra):
    return {'batchId': str(uuid4()), 'source': 'synthetic fixture',
            'observedAt': datetime.fromtimestamp(clock[0], timezone.utc).isoformat(),
            'assets': [{'id': 'host', 'ip': '192.0.2.10', 'name': 'first'}], 'links': [], **extra}


def submit(client, run, data):
    return client.post(f"/api/v1/runs/{run['id']}/observations", json=data)


def test_saved_before_analysis_failure_and_idempotent_retry(setup):
    client, store, clock, url = setup
    run = create(client)
    data = batch(clock)
    saved = submit(client, run, data).json()
    assert saved['topology']['batches'][0]['status'] == 'pending'
    assert saved['topology']['raw']['assets'][0]['name'] == 'first'
    assert submit(client, run, data).json()['revision'] == saved['revision']
    assert submit(client, run, {**data, 'source': 'different'}).status_code == 409
    def broken(_):
        raise RuntimeError('private-provider-secret')
    store.analyze_once(broken)
    failed = store.get(run['id'])
    assert failed['topology']['batches'][0]['status'] == 'failed'
    assert failed['topology']['raw'] == saved['topology']['raw']
    assert 'private-provider-secret' not in str(failed)
    route = f"/api/v1/runs/{run['id']}/observations/{data['batchId']}/retry"
    command = {'requestId': str(uuid4()), 'expectedVersion': failed['revision']}
    assert client.post(route, json=command).status_code == 200
    assert client.post(route, json=command).status_code == 200
    restarted = Store(url, clock=lambda: clock[0])
    try:
        restarted.analyze_once()
        result = restarted.get(run['id'])
        assert result['topology']['batches'][0]['status'] == 'completed'
        assert result['topology']['batches'][0]['attempts'] == 2
        assert result['topology']['raw'] == saved['topology']['raw']
        events = restarted.events(run['id'], saved['plan']['events'][-1]['sequence'])
        assert [e['type'] for e in events] == ['analysis.started', 'analysis.failed', 'analysis.queued', 'analysis.started', 'analysis.completed']
    finally:
        restarted.close()


def test_late_batches_merge_fields_without_regressing_newer_data(setup):
    client, store, clock, _ = setup
    run = create(client)
    newer = batch(clock, assets=[{'id': 'host', 'ip': '192.0.2.10', 'name': 'new', 'ports': [22]}])
    assert submit(client, run, newer).status_code == 200
    clock[0] -= 60
    older = batch(clock, assets=[{'id': 'host', 'ip': '192.0.2.10', 'name': 'old', 'os': 'Linux'}])
    result = submit(client, run, older).json()['topology']['raw']['assets']
    assert result == [{'id': 'host', 'ip': '192.0.2.10', 'name': 'new', 'os': 'Linux', 'ports': [22]}]


def test_scope_validation_is_atomic_and_links_wait_for_endpoints(setup):
    client, store, clock, _ = setup
    run = create(client)
    invalid = batch(clock, assets=[{'id': 'host', 'ip': '192.0.2.10'}, {'id': 'outside', 'ip': '192.0.2.20'}])
    assert submit(client, run, invalid).status_code == 422
    assert store.get(run['id'])['topology']['batches'] == []
    links = [{'id': 'e1', 'source': 'host', 'target': 'later', 'kind': 'neighbor', 'protocol': 'LLDP', 'localPort': 'Gi0/1'}]
    data = batch(clock, links=links)
    saved = submit(client, run, data).json()
    assert len(saved['topology']['raw']['neighbors']) == 1
    assert len(saved['topology']['raw']['assets']) == 1
    assert submit(client, run, batch(clock, assets=[], links=links)).status_code == 409
    assert submit(client, run, batch(clock, assets=[{'id': 'x', 'ip': '192.0.2.10', 'ports': [True]}])).status_code == 422
    assert submit(client, run, batch(clock, observedAt='2026-01-01T00:00:00')).status_code == 422


def test_expired_analysis_and_cancel_preserve_results(setup):
    client, store, clock, _ = setup
    run = create(client)
    data = batch(clock)
    submit(client, run, data)
    def crashed(_):
        raise SystemExit('simulated worker process loss')
    with pytest.raises(SystemExit):
        store.analyze_once(crashed)
    assert store.get(run['id'])['topology']['batches'][0]['status'] == 'running'
    clock[0] += 31
    store.analyze_once()
    result = store.get(run['id'])
    assert result['topology']['batches'][0]['status'] == 'failed'
    assert result['topology']['raw']['assets']
    response = client.post(f"/api/v1/runs/{run['id']}/commands", json={
        'requestId': str(uuid4()), 'expectedVersion': result['revision'], 'action': 'cancel'})
    assert response.status_code == 200
    assert submit(client, run, batch(clock)).status_code == 409
    assert store.get(run['id'])['topology']['raw']['assets']


def test_analysis_does_not_block_other_batches_and_stops_after_three_attempts(setup):
    client, store, clock, _ = setup
    run = create(client)
    first = batch(clock)
    second = batch(clock, assets=[{'id': 'host', 'ip': '192.0.2.10', 'os': 'Linux'}])
    submit(client, run, first)
    submit(client, run, second)
    def selective(data):
        if data['batchId'] == first['batchId']:
            raise ValueError('fail this batch only')
        return 'other batch completed'
    store.analyze_once(selective)
    store.analyze_once(selective)
    for attempt in range(2):
        current = store.get(run['id'])
        route = f"/api/v1/runs/{run['id']}/observations/{first['batchId']}/retry"
        assert client.post(route, json={'requestId': str(uuid4()), 'expectedVersion': current['revision']}).status_code == 200
        store.analyze_once(selective)
    result = store.get(run['id'])
    assert {b['status'] for b in result['topology']['batches']} == {'completed', 'failed'}
    assert client.post(route, json={'requestId': str(uuid4()), 'expectedVersion': result['revision']}).status_code == 409


def test_stale_attempt_cannot_overwrite_retry_and_updates_do_not_reset_clock(setup):
    client, store, clock, _ = setup
    run = create(client)
    clock[0] += 1
    saved = submit(client, run, batch(clock)).json()
    store.work_once('worker')
    assert store.get(run['id'])['plan']['elapsed'] == 1
    batch_id = saved['topology']['batches'][0]['id']
    def slow_attempt(_):
        clock[0] += 31
        store.analyze_once()  # Another worker expires the original lease.
        current = store.get(run['id'])
        route = f"/api/v1/runs/{run['id']}/observations/{batch_id}/retry"
        assert client.post(route, json={'requestId': str(uuid4()), 'expectedVersion': current['revision']}).status_code == 200
        store.analyze_once(lambda _: 'fresh result')
        return 'stale result'
    store.analyze_once(slow_attempt)
    result = store.get(run['id'])['topology']['batches'][0]
    assert result['summary'] == 'fresh result'
    assert result['attempts'] == 2
