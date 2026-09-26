from uuid import uuid4
from honeyagent.store import Store, fingerprint, ObservationBatch
from honeyagent.observations import ObservationInput
from test_runs import setup, create, draft
from test_observations import batch, submit


def scoped_run(client):
    request = draft()
    request['plan']['scope'] = ['192.0.2.10', '192.0.2.11']
    return create(client, request)


def records(clock):
    return batch(clock, assets=[{'id': 'sw', 'ip': '192.0.2.10', 'type': 'switch'},
                                {'id': 'host', 'ip': '192.0.2.11'}],
        arp=[{'id': 'arp-1', 'observer': 'sw', 'ip': '192.0.2.11', 'mac': '00:11:22:33:44:55', 'vlan': 10}],
        fdb=[{'id': 'fdb-1', 'switch': 'sw', 'port': 'Gi1/0/1', 'mac': '0011.2233.4455', 'vlan': 10}])


def test_preview_is_read_only_and_confirmed_evidence_survives_restart(setup):
    client, store, clock, url = setup
    run = scoped_run(client)
    data = records(clock)
    route = f"/api/v1/runs/{run['id']}/observations/preview"
    preview = client.post(route, json=data)
    assert preview.status_code == 200, preview.text
    assert preview.json()['duplicate'] is False
    assert preview.json()['raw']['arp'][0]['mac'] == '001122334455'
    assert store.get(run['id'])['revision'] == run['revision']
    assert store.get(run['id'])['topology']['batches'] == []
    saved = submit(client, run, data).json()
    assert saved['topology']['raw'] == preview.json()['raw']
    assert saved['topology']['batches'][0]['linkCount'] == 2
    assert saved['topology']['raw']['fdb'][0]['evidenceId'] == data['batchId'] + '/fdb-1'
    assert client.post(route, json=data).json()['duplicate'] is True
    assert submit(client, run, data).json()['revision'] == saved['revision']
    store.analyze_once()
    assert '1 条 ARP、1 条 FDB' in store.get(run['id'])['topology']['batches'][0]['summary']
    other = Store(url)
    try:
        assert other.get(run['id'])['topology']['raw'] == saved['topology']['raw']
    finally:
        other.close()


def test_all_evidence_types_share_identity_limits_and_scope_validation(setup):
    client, store, clock, _ = setup
    run = scoped_run(client)
    data = records(clock)
    bad = [
        {**data, 'arp': [{**data['arp'][0], 'ip': '192.0.2.99'}]},
        {**data, 'arp': [{**data['arp'][0], 'vlan': True}]},
        {**data, 'fdb': [{**data['fdb'][0], 'vlan': 4095}]},
        {**data, 'arp': [{**data['arp'][0], 'mac': 'ff:ff:ff:ff:ff:ff'}]},
        {**data, 'fdb': [{**data['fdb'][0], 'id': 'arp-1'}]},
        {**data, 'assets': [{**data['assets'][0], 'managed': True}]},
    ]
    for payload in bad:
        assert client.post(f"/api/v1/runs/{run['id']}/observations/preview", json=payload).status_code == 422
        assert submit(client, run, payload).status_code == 422
    assert store.get(run['id'])['topology']['batches'] == []
    assert submit(client, run, data).status_code == 200
    duplicate = batch(clock, assets=[], links=[{'id': 'arp-1', 'source': 'sw', 'target': 'host', 'kind': 'flow', 'protocol': 'TCP'}])
    assert submit(client, run, duplicate).status_code == 409


def test_preview_does_not_bypass_changed_state_and_legacy_replay_keeps_digest(setup):
    client, store, clock, _ = setup
    run = scoped_run(client)
    data = batch(clock, assets=[{'id': 'legacy', 'ip': '192.0.2.10'}])
    saved = submit(client, run, data).json()
    legacy = ObservationInput(**data).model_dump(mode='json', exclude_none=True)
    legacy.pop('arp'); legacy.pop('fdb'); legacy.pop('routes')
    with store.sessions() as db:
        assert db.get(ObservationBatch, (run['id'], data['batchId'])).digest == fingerprint(legacy)
    assert submit(client, run, {**data, 'arp': [], 'fdb': []}).json()['revision'] == saved['revision']
    proposed = records(clock)
    assert client.post(f"/api/v1/runs/{run['id']}/observations/preview", json=proposed).status_code == 200
    assert client.post(f"/api/v1/runs/{run['id']}/commands", json={
        'requestId': str(uuid4()), 'expectedVersion': saved['revision'], 'action': 'cancel'}).status_code == 200
    assert submit(client, run, proposed).status_code == 409


def test_asset_mac_provenance_and_evidence_before_devices(setup):
    client, store, clock, _ = setup
    run = scoped_run(client)
    data = records(clock)
    early = {**data, 'assets': []}
    assert submit(client, run, early).status_code == 200
    assert store.get(run['id'])['topology']['raw']['assets'] == []
    later = batch(clock, assets=[{**data['assets'][1], 'mac': '00-11-22-33-44-55'}])
    view = submit(client, run, later).json()['topology']['raw']
    assert view['assets'][0]['mac'] == '001122334455'
    assert view['assets'][0]['macEvidence']['evidenceId'] == later['batchId'] + '/asset/host'
    assert view['arp'][0]['collector'] == data['source']


def test_limits_count_all_table_types_together(setup):
    client, store, clock, _ = setup
    run = scoped_run(client)
    def rows(prefix, count):
        return [{'id': f'{prefix}-{i}', 'switch': 'sw', 'port': 'Gi1', 'mac': '001122334455'} for i in range(count)]
    oversized = batch(clock, assets=[], fdb=rows('large', 500), arp=[
        {'id': 'extra', 'observer': 'sw', 'ip': '192.0.2.10', 'mac': '001122334455'}])
    assert submit(client, run, oversized).status_code == 422
    for index in range(6):
        assert submit(client, run, batch(clock, assets=[], fdb=rows(str(index), 500))).status_code == 200
    extra = batch(clock, assets=[], fdb=rows('overflow', 1))
    assert client.post(f"/api/v1/runs/{run['id']}/observations/preview", json=extra).status_code == 422
    assert submit(client, run, extra).status_code == 422
    assert len(store.get(run['id'])['topology']['batches']) == 6


def test_limits_count_all_table_types_together(setup):
    client, store, clock, _ = setup
    run = scoped_run(client)
    def rows(prefix, count):
        return [{'id': f'{prefix}-{i}', 'switch': 'sw', 'port': 'Gi1', 'mac': '001122334455'} for i in range(count)]
    oversized = batch(clock, assets=[], fdb=rows('large', 500), arp=[
        {'id': 'extra', 'observer': 'sw', 'ip': '192.0.2.10', 'mac': '001122334455'}])
    assert submit(client, run, oversized).status_code == 422
    for index in range(6):
        assert submit(client, run, batch(clock, assets=[], fdb=rows(str(index), 500))).status_code == 200
    extra = batch(clock, assets=[], fdb=rows('overflow', 1))
    assert client.post(f"/api/v1/runs/{run['id']}/observations/preview", json=extra).status_code == 422
    assert submit(client, run, extra).status_code == 422
    assert len(store.get(run['id'])['topology']['batches']) == 6
