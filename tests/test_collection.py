from ipaddress import IPv4Network
from uuid import uuid4
import pytest
from test_runs import setup
from honeyagent.store import Store
from honeyagent.collection import CollectionInput, preview
from honeyagent.collection import tcp_port
import socket

NETWORKS = [IPv4Network('192.0.2.0/24')]


def request(**extra):
    return {'requestId': str(uuid4()), 'conversationId': str(uuid4()), 'title': 'synthetic TCP job',
            'targets': ['192.0.2.10', '192.0.2.11'], 'ports': [22, 443], **extra}


def create(client, monkeypatch, **extra):
    monkeypatch.setenv('HONEYAGENT_ALLOWED_CIDRS', '192.0.2.0/24')
    body = request(**extra)
    assert client.post('/api/v1/collections/preview', json=body).status_code == 200
    response = client.post('/api/v1/collections', json=body)
    assert response.status_code == 200, response.text
    return response.json(), body


def test_policy_preview_and_creation_are_bounded_and_idempotent(setup, monkeypatch):
    client, store, clock, _ = setup
    monkeypatch.delenv('HONEYAGENT_ALLOWED_CIDRS', raising=False)
    assert client.post('/api/v1/collections', json=request()).status_code == 422
    run, body = create(client, monkeypatch)
    assert client.post('/api/v1/collections', json=body).json()['id'] == run['id']
    assert client.post('/api/v1/collections', json={**body, 'ports': [80]}).status_code == 409
    for invalid in [request(targets=['198.51.100.1']), request(targets=['192.0.2.0/24']), request(ports=[True]), request(targets=['example.com'])]:
        assert client.post('/api/v1/collections/preview', json=invalid).status_code == 422
    assert preview(CollectionInput(**request(targets=['192.0.2.0/30'])), NETWORKS)['targets'] == ['192.0.2.1', '192.0.2.2']


def test_real_mode_uses_results_not_demo_timer_and_keeps_partial_failures(setup, monkeypatch):
    client, store, clock, _ = setup
    run, _ = create(client, monkeypatch)
    clock[0] += 10
    store.work_once('worker')
    assert store.get(run['id'])['plan']['elapsed'] == 0
    store.collect_once(lambda ip, ports, timeout: [{'port': 22, 'status': 'open'}, {'port': 443, 'status': 'closed'}], NETWORKS)
    partial = store.get(run['id'])
    assert partial['collection']['processed'] == 1
    assert len(partial['topology']['raw']['assets']) == 1
    assert partial['topology']['raw']['assets'][0]['ports'] == [22]
    assert partial['topology']['raw']['flows'] == []
    store.collect_once(lambda ip, ports, timeout: [{'port': p, 'status': 'timeout'} for p in ports], NETWORKS)
    final = store.get(run['id'])
    assert final['plan']['status'] == 'completed'
    assert final['collection']['status'] == 'partial'
    assert final['collection']['processed'] == 2
    event_types = [event['type'] for event in final['plan']['events']]
    assert event_types[-2:] == ['collection.target_saved', 'collection.finished']
    assert event_types.count('collection.finished') == 1
    assert all(s['status'] == 'skipped' for s in final['plan']['steps'][2:5])
    assert len(final['topology']['raw']['assets']) == 1  # Timeout is not a discovered asset.


def test_pause_cancel_and_revoked_scope_prevent_new_connections(setup, monkeypatch):
    client, store, clock, _ = setup
    run, _ = create(client, monkeypatch)
    def command(action):
        latest = store.get(run['id'])
        return client.post(f"/api/v1/runs/{run['id']}/commands", json={'requestId':str(uuid4()), 'expectedVersion':latest['revision'], 'action':action})
    assert command('pause').status_code == 200
    called = []
    def probe(*args):
        called.append(args)
        return [{'port': 22, 'status': 'closed'}, {'port': 443, 'status': 'closed'}]
    assert not store.collect_once(probe, NETWORKS)
    assert command('resume').status_code == 200
    store.collect_once(probe, [])  # Whitelist revoked after preview.
    assert called == []
    assert command('cancel').status_code == 200
    assert not store.collect_once(probe, NETWORKS)
    assert called == []


def test_worker_crash_records_gap_without_silent_reprobe(setup, monkeypatch):
    client, store, clock, url = setup
    run, _ = create(client, monkeypatch)
    def crashed(*args):
        raise SystemExit('synthetic worker loss')
    with pytest.raises(SystemExit):
        store.collect_once(crashed, NETWORKS)
    clock[0] += 16
    restarted = Store(url, clock=lambda: clock[0])
    try:
        assert restarted.collect_once(crashed, NETWORKS)
        result = restarted.get(run['id'])
        assert result['collection']['processed'] == 1
        assert result['collection']['results'][0]['ports'][0]['status'] == 'error'
    finally:
        restarted.close()


def test_late_probe_cannot_publish_after_cancellation(setup, monkeypatch):
    client, store, clock, _ = setup
    run, _ = create(client, monkeypatch)
    def cancelled(*args):
        latest = store.get(run['id'])
        response = client.post(f"/api/v1/runs/{run['id']}/commands", json={'requestId':str(uuid4()), 'expectedVersion':latest['revision'], 'action':'cancel'})
        assert response.status_code == 200
        return [{'port': 22, 'status': 'open'}, {'port': 443, 'status': 'open'}]
    assert not store.collect_once(cancelled, NETWORKS)
    assert store.get(run['id'])['topology']['raw']['assets'] == []


def test_model_requires_config_and_explicit_data_consent(setup, monkeypatch):
    client, store, clock, _ = setup
    monkeypatch.setenv('HONEYAGENT_ALLOWED_CIDRS', '192.0.2.0/24')
    monkeypatch.delenv('SILICONFLOW_API_KEY', raising=False)
    assert client.post('/api/v1/collections/preview', json=request(analysis='siliconflow')).status_code == 422
    assert client.post('/api/v1/collections/preview', json=request(analysis='siliconflow', allowExternalAnalysis=True)).status_code == 422
    monkeypatch.setenv('SILICONFLOW_API_KEY', 'synthetic-placeholder')
    monkeypatch.setenv('SILICONFLOW_MODEL', 'test/model')
    assert client.post('/api/v1/collections/preview', json=request(analysis='siliconflow', allowExternalAnalysis=True)).status_code == 200


@pytest.mark.parametrize('error,status', [(None,'open'),(ConnectionRefusedError(10061,'refused'),'closed'),(socket.timeout(),'timeout'),(OSError(101,'unreachable'),'error')])
def test_tcp_adapter_uses_only_numeric_target_and_closes_socket(monkeypatch,error,status):
    calls=[]
    class FakeSocket:
        def __enter__(self):return self
        def __exit__(self,*args):calls.append('closed')
        def settimeout(self,value):calls.append(value)
        def connect(self,address):
            calls.append(address)
            if error:raise error
    monkeypatch.setattr(socket,'socket',lambda *args:FakeSocket())
    assert tcp_port('192.0.2.10',22,1)=={'port':22,'status':status}
    assert calls==[1,('192.0.2.10',22),'closed']


def test_model_partial_output_survives_failure_and_retry_does_not_recollect(setup,monkeypatch):
    from honeyagent import model_analysis
    client,store,clock,_=setup
    monkeypatch.setenv('SILICONFLOW_API_KEY','synthetic-placeholder')
    monkeypatch.setenv('SILICONFLOW_MODEL','test/model')
    run,_=create(client,monkeypatch,targets=['192.0.2.10'],analysis='siliconflow',allowExternalAnalysis=True)
    store.collect_once(lambda ip,ports,timeout:[{'port':p,'status':'open'} for p in ports],NETWORKS)
    saved=store.get(run['id'])
    def interrupted(body,emit):
        emit('观测 [A:ip-192.0.2.10] 已收到，后续内容未完成。')
        raise RuntimeError('provider-secret-must-not-leak')
    monkeypatch.setattr(model_analysis,'analyze_model',interrupted)
    store.analyze_once()
    failed=store.get(run['id'])
    batch=failed['topology']['batches'][0]
    assert batch['mode']=='siliconflow' and batch['status']=='failed'
    assert '[A:ip-192.0.2.10]' in batch['summary']
    assert 'provider-secret-must-not-leak' not in str(failed)
    assert failed['topology']['raw']==saved['topology']['raw']
    assert failed['collection']['processed']==1
    route=f"/api/v1/runs/{run['id']}/observations/{batch['id']}/retry"
    assert client.post(route,json={'requestId':str(uuid4()),'expectedVersion':failed['revision']}).status_code==200
    monkeypatch.setattr(model_analysis,'analyze_model',lambda body,emit:'[A:ip-192.0.2.10] 仅能确认指定端口响应。')
    store.analyze_once()
    final=store.get(run['id'])
    assert final['topology']['batches'][0]['status']=='completed'
    assert final['collection']['processed']==1
