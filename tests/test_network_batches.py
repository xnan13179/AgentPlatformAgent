"""All responses are synthetic; this suite never probes a real address."""
import ctypes
import ipaddress
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from tracegrid.application.network_execution import execute_unit, has_gaps
from tracegrid.application.network_projection import observe_hosts
from tracegrid.application.runtime import Runtime
from tracegrid.domain.scope import validate_request
from tracegrid.domain.network.batches import host_units, discovery_scopes
from tracegrid.domain.network.plan import validate_plan
from tracegrid.storage.runs import RunStore
from tracegrid.tools.network.neighbors import normalize_neighbors
from tracegrid.tools.network.windows_icmp import echo, EchoReply
from tracegrid.model.task_snapshot import task_snapshot


class BatchTests(unittest.TestCase):
    def request(self, scope='172.26.224.0/19'):
        return validate_request({'requestId': 'batch-fixture', 'mode': 'network', 'scope': scope,
                                 'ports': [80], 'approved': True})

    def test_lan_cidr_is_accepted_without_replacing_it_by_local_ip(self):
        request = self.request()
        self.assertEqual(request['scope'], '172.26.224.0/19')
        with self.assertRaises(ValueError): validate_request({**request, 'mode': 'tcp', 'approved': True})
        with self.assertRaises(ValueError): self.request('172.16.0.0/12')

    def test_batches_cover_entire_large_prefix_including_internal_octet_boundaries(self):
        units = host_units(self.request()['scope'], [80])
        addresses = [target for unit in units for target in unit['targets']]
        self.assertEqual(len(addresses), 8190)
        self.assertEqual(len(set(addresses)), 8190)
        self.assertIn('172.26.225.0', addresses)
        self.assertIn('172.26.224.255', addresses)
        self.assertEqual(addresses[-1], '172.26.255.254')
        self.assertTrue(all(len(unit['targets']) <= 64 for unit in units))
        scopes = [ipaddress.ip_network(scope) for scope in discovery_scopes('172.26.224.0/19')]
        self.assertEqual(sum(scope.num_addresses for scope in scopes), 8192)
        self.assertTrue(all(scope.num_addresses <= 128 for scope in scopes))
        self.assertTrue(all(scope.subnet_of(ipaddress.ip_network('172.26.224.0/19')) for scope in scopes))

    def test_batch_preserves_timeouts_and_closed_port_host_without_faking_open_services(self):
        class Tools:
            def execute(self, tool, req, target, ports):
                return {'available': True, 'target': target, 'ports': [{'port': 80, 'status': 'closed' if target.endswith('.2') else 'timeout'}]}
        result = execute_unit(Tools(), 'tcp_connect', self.request(), {'targets': ['172.26.224.2', '172.26.224.3'], 'ports': [80]})
        self.assertEqual(result['responded'], 1)
        self.assertTrue(has_gaps(result))
        run = {'id': 'fixture', 'operations': [], 'evidence': []}
        observe_hosts(run, 'tcp_connect', result, 'fixture-E1')
        asset = next(op['change']['node'] for op in run['operations'] if op['change'].get('node') and op['change']['node']['id'] != 'agent-observer')
        self.assertEqual(asset['ip'], '172.26.224.2')
        self.assertEqual(asset['openPorts'], [])
        with self.assertRaises(ValueError): execute_unit(Tools(), 'tcp_connect', self.request(), {'targets': ['8.8.8.8'], 'ports': [80]})
        with self.assertRaises(ValueError): execute_unit(Tools(), 'naabu_discovery', self.request(), {'target': None, 'scope': '10.0.0.0/24', 'ports': [80]})

    def test_neighbor_cache_is_scoped_and_never_becomes_an_online_or_physical_link_claim(self):
        rows = [{'ip': '10.0.0.2', 'mac': '02-00-00-00-00-02', 'state': 'Stale'},
                {'ip': '10.0.0.3', 'mac': '00-00-00-00-00-00', 'state': 'Incomplete'},
                {'ip': '10.0.0.255', 'mac': 'ff-ff-ff-ff-ff-ff', 'state': 'Permanent'},
                {'ip': '10.0.1.2', 'mac': '02-00-00-00-00-04', 'state': 'Reachable'}]
        hosts = normalize_neighbors(rows, '10.0.0.0/24')
        self.assertEqual([host['ip'] for host in hosts], ['10.0.0.2'])
        run = {'id': 'fixture', 'operations': [], 'evidence': []}
        observe_hosts(run, 'neighbor_inventory', {'hosts': hosts}, 'fixture-E2')
        self.assertFalse(any(op['change'].get('link') for op in run['operations']))
        self.assertIn('待复核', run['operations'][0]['change']['node']['source'])
        self.assertEqual(normalize_neighbors(rows, '10.0.0.2/32')[0]['ip'], '10.0.0.2')
        self.assertEqual(normalize_neighbors(rows, '10.0.0.2/31')[0]['ip'], '10.0.0.2')

    def test_icmp_api_rejects_unreachable_and_wrong_host_replies(self):
        class Function:
            def __init__(self, callback): self.callback = callback
            def __call__(self, *args): return self.callback(*args)
        for status, wrong_host, expected in ((0, False, True), (11003, False, False), (0, True, False)):
            def send(handle, address, data, length, opts, buffer, size, timeout):
                reply = EchoReply.from_buffer(buffer)
                reply.address = address + 1 if wrong_host else address
                reply.status = status
                return 1
            api = type('Api', (), {})()
            api.IcmpCreateFile = Function(lambda: 42)
            api.IcmpCloseHandle = Function(lambda handle: 1)
            api.IcmpSendEcho = Function(send)
            with patch.object(ctypes, 'WinDLL', return_value=api, create=True):
                self.assertEqual(echo('10.0.0.2', .5)['reply'], expected)

    def test_model_view_keeps_late_positive_evidence_and_final_asset_patches(self):
        records = [{'available': True, 'target': f'10.0.0.{index}', 'ports': [{'port': 80, 'status': 'timeout'}]} for index in range(1, 64)]
        records.append({'available': True, 'target': '10.0.0.64', 'ports': [{'port': 80, 'status': 'open'}]})
        run = {'status': 'partial', 'request': {'scope': '10.0.0.0/24'}, 'operations': [
            {'change': {'node': {'id': 'host', 'openPorts': [], 'source': 'neighbor cache'}}},
            {'change': {'patch': {'id': 'host', 'openPorts': [80], 'source': 'actual TCP response'}}}],
            'evidence': [{'id': 'E-last', 'method': 'tcp_connect', 'record': {'records': records}}]}
        view = task_snapshot(run)
        self.assertEqual(view['assets'][0]['openPorts'], [80])
        record = view['evidence'][0]['record']
        self.assertEqual(record['probeSummary']['portStates'], {'timeout': 63, 'open': 1})
        self.assertEqual(record['positiveRecords'][0]['target'], '10.0.0.64')
        self.assertEqual(len(run['evidence'][0]['record']['records']), 64)  # raw history remains intact

    def test_neighbor_refresh_is_scheduled_after_active_discovery(self):
        plan = validate_plan({'summary': 'fixture', 'steps': [
            {'id': 'tcp', 'tool': 'tcp_connect', 'dependsOn': [], 'reason': 'fixture'},
            {'id': 'review', 'tool': 'exposure_review', 'dependsOn': [], 'reason': 'fixture'}]})
        tools = [step['tool'] for step in plan['steps']]
        self.assertLess(tools.index('tcp_connect'), tools.index('neighbor_refresh'))
        self.assertLess(tools.index('neighbor_refresh'), tools.index('exposure_review'))

    def test_large_network_workflow_reaches_hosts_in_later_batches_and_reports_progress(self):
        class Tools:
            def capabilities(self): return []
            def execute(self, tool, request, target=None, ports=None):
                if tool in ('neighbor_inventory', 'neighbor_refresh'): return {'available': True, 'status': 'completed', 'hosts': []}
                if tool == 'icmp_echo': return {'available': True, 'target': target, 'reply': target == '10.0.1.77'}
                return {'available': True, 'target': target, 'ports': [{'port': 80, 'status': 'closed' if target in ('10.0.0.2', '10.0.1.77') else 'timeout'}]}
        class Assistant:
            def decide(self, run, candidates, *_):
                return {'stepId': candidates[0]['id'], 'reason': 'synthetic ready action'}
            def plan(self, *_):
                return validate_plan({'summary': 'fixture plan', 'steps': [
                    {'id': 's1', 'tool': 'tcp_connect', 'dependsOn': [], 'reason': 'fixture'},
                    {'id': 's2', 'tool': 'exposure_review', 'dependsOn': ['s1'], 'reason': 'fixture'}]})
        with tempfile.TemporaryDirectory() as folder:
            store = RunStore(Path(folder)); runtime = Runtime(store, Assistant(), network_tools=Tools())
            ident = runtime.create({**self.request('10.0.0.0/23'), 'approved': True})['id']
            for _ in range(300):
                run = store.get(ident)
                if run['status'] in ('partial', 'completed', 'failed'): break
                time.sleep(.01)
            self.assertEqual(run['status'], 'partial')
            assets = {op['change']['node']['ip'] for op in run['operations'] if op['change'].get('node')}
            self.assertEqual(assets, {'10.0.0.2', '10.0.1.77', 'Agent'})
            tcp_step = next(step for step in run['plan']['steps'] if step['tool'] == 'tcp_connect')
            state = run['stepResults'][tcp_step['id']]
            self.assertEqual(state['cursor'], 8)
            self.assertEqual(sum(len(unit['targets']) for unit in state['units']), 510)
            self.assertEqual(run['phase'], 'finished')


if __name__ == '__main__': unittest.main()
