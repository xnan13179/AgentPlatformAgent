import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from tracegrid.application.runtime import Runtime
from tracegrid.domain.scope import validate_request
from tracegrid.domain.network.plan import default_plan, validate_plan
from tracegrid.model.planner import plan_network
from tracegrid.storage.runs import RunStore
from tracegrid.tools.network.nmap import nmap_scan, parse_xml
from tracegrid.tools.network.services import http_headers, tls_certificate, ssh_banner
from tracegrid.domain.network.review import review_service


class Assistant:
    def plan(self, request, capabilities):
        return default_plan()
    def answer(self, *args):
        return '只依据采集证据分析。'
    def decide(self, run, candidates, *_):
        return {'stepId': candidates[0]['id'], 'reason': 'synthetic AI chooses the next ready tool'}


class Tools:
    def __init__(self):
        self.calls = []
    def capabilities(self):
        return []
    def execute(self, tool, request, target=None, ports=None):
        self.calls.append((tool, target, ports))
        if tool.startswith('nmap_'):
            return {'available': False, 'status': 'skipped', 'reason': 'fixture: Nmap absent', 'hosts': []}
        if tool == 'icmp_echo':
            return {'available': True, 'target': target, 'reply': False}
        if tool == 'tcp_connect':
            return {'available': True, 'status': 'completed', 'target': target,
                    'ports': [{'port': port, 'status': 'open' if target.endswith('.1') else 'timeout'} for port in request['ports']]}
        if tool == 'http_headers':
            return {'available': True, 'status': 'completed', 'port': ports[0], 'headers': {'server': 'fixture'}, 'httpStatus': 200}
        if tool == 'tls_certificate':
            return {'available': True, 'status': 'completed', 'port': ports[0], 'verifiedForIp': False, 'reason': 'fixture private CA'}
        return {'available': True, 'status': 'completed', 'port': ports[0], 'banner': 'SSH-2.0-Fixture'}


class NetworkTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.store = RunStore(Path(self.directory.name))
        self.tools = Tools()
        self.runtime = Runtime(self.store, Assistant(), network_tools=self.tools)
    def request(self, **changes):
        return {'requestId': 'fixture-net', 'scope': '127.0.0.0/30', 'mode': 'network', 'approved': True,
                'ports': [22, 80, 443], 'note': '发现 Web 和 SSH 并体检', **changes}
    def finished(self, ident):
        for _ in range(300):
            run = self.store.get(ident)
            if run['status'] in ('completed', 'partial', 'cancelled', 'failed'):
                return run
            time.sleep(.01)
        self.fail('workflow did not finish')
    def test_model_plans_atomic_operations_with_evidence_graph_and_service_reviews(self):
        run = self.finished(self.runtime.create(self.request())['id'])
        self.assertEqual(run['status'], 'partial')  # missing Nmap + TCP timeout is explicit
        self.assertEqual(run['plan']['source'], 'model')
        self.assertEqual(run['processed'], run['total'])
        nodes = [op['change']['node'] for op in run['operations'] if op['change'].get('node')]
        self.assertEqual({n['ip'] for n in nodes}, {'127.0.0.1', 'Agent'})
        links = [op['change']['link'] for op in run['operations'] if op['change'].get('link')]
        self.assertEqual(len(links), 1)
        self.assertIn('非物理', links[0]['label'])
        self.assertTrue(any(e['method'] == 'http_headers' for e in run['evidence']))
        assessment = next(op['assessment'] for op in reversed(run['operations']) if op.get('assessment'))
        self.assertEqual(assessment['coverage'], 'service-baseline')
        self.assertEqual(len(assessment['checks']), 4)  # HTTP and HTTPS each have a distinct observation
        self.assertFalse(any(f['verified'] for f in assessment['findings']))
        self.assertTrue(all(target != '127.0.0.2' for tool, target, _ in self.tools.calls if tool in ('http_headers', 'tls_certificate', 'ssh_banner', 'nmap_services')))
    def test_no_asset_fabrication_when_all_probes_timeout(self):
        self.tools.execute = lambda tool, req, target=None, ports=None: ({'available': True, 'target': target,
            'ports': [{'port': 80, 'status': 'timeout'}]} if tool == 'tcp_connect' else {'available': False, 'hosts': []})
        run = self.finished(self.runtime.create(self.request())['id'])
        self.assertFalse(any(op['change'].get('node') or op['change'].get('link') for op in run['operations']))
        self.assertTrue(any(s['status'] == 'skipped' for s in run['stepResults'].values()))
    def test_invalid_model_plan_pauses_without_any_tool_or_fallback(self):
        self.runtime.assistant.plan = lambda *_: {'summary': 'unsafe', 'steps': [{'id': 'x', 'tool': 'shell', 'dependsOn': [], 'reason': 'x'}]}
        ident = self.runtime.create(self.request())['id']
        self.runtime.workers[ident].join(3)
        run = self.store.get(ident)
        self.assertEqual(run['status'], 'paused')
        self.assertIn('AI', run['error'])
        self.assertEqual(self.tools.calls, [])
    def test_network_requires_explicit_scope_and_rejects_model_target_parameters(self):
        for changes in ({'approved': False}, {'scope': '8.8.8.8'}, {'scope': '10.0.0.0/8'}):
            with self.assertRaises(ValueError): validate_request(self.request(**changes))
        plan = default_plan()
        plan['steps'][0]['target'] = '8.8.8.8'
        with self.assertRaises(ValueError): validate_plan(plan)
        plan = default_plan()
        previous_id = plan['steps'][0]['id']
        plan['steps'][0]['id'] = 'step_1-discover'
        for step in plan['steps']:
            step['dependsOn'] = ['step_1-discover' if ident == previous_id else ident for ident in step['dependsOn']]
        self.assertEqual(validate_plan(plan)['steps'][0]['id'], 'step_1-discover')
    def test_cancellation_during_atom_retains_result_and_stops_following_atoms(self):
        entered, release = threading.Event(), threading.Event()
        original = self.tools.execute
        def collect(*args):
            entered.set(); release.wait(2)
            return original(*args)
        self.tools.execute = collect
        ident = self.runtime.create(self.request())['id']
        self.assertTrue(entered.wait(2))
        self.runtime.command(ident, 'cancel'); release.set()
        self.runtime.workers[ident].join(2)
        run = self.store.get(ident)
        self.assertEqual(run['status'], 'cancelled')
        self.assertEqual(len(run['evidence']), 1)
        self.assertEqual(len(self.tools.calls), 1)
    def test_pause_resume_skips_completed_units_and_preserves_prior_evidence(self):
        entered, release = threading.Event(), threading.Event()
        original = self.tools.execute
        def collect(*args):
            if args[0] == 'tcp_connect' and args[2] == '127.0.0.1':
                entered.set(); release.wait(2)
            return original(*args)
        self.tools.execute = collect
        ident = self.runtime.create(self.request())['id']
        self.assertTrue(entered.wait(2))
        self.runtime.command(ident, 'pause'); release.set()
        self.runtime.workers[ident].join(2)
        before = self.store.get(ident)['evidence']
        self.runtime.command(ident, 'resume')
        run = self.finished(ident)
        self.assertEqual(run['evidence'][:len(before)], before)
        self.assertEqual(sum(tool == 'tcp_connect' and target == '127.0.0.1' for tool, target, _ in self.tools.calls), 1)
    def test_nmap_parser_filters_targets_and_ports_and_does_not_load_entities(self):
        xml = '<nmaprun><host><status state="up" reason="syn-ack"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="fixture"/></port><port protocol="tcp" portid="22"><state state="open"/></port></ports></host><host><status state="up"/><address addr="8.8.8.8" addrtype="ipv4"/></host></nmaprun>'
        hosts = parse_xml(xml, '127.0.0.1/32', [80])
        self.assertEqual(len(hosts), 1)
        self.assertEqual([s['port'] for s in hosts[0]['services']], [80])
        with self.assertRaises(ValueError): parse_xml('<!ENTITY x "boom"><nmaprun/>', '127.0.0.1/32', [80])
    def test_nmap_uses_fixed_scope_flags_without_shell_or_scripts(self):
        def run(args, **kwargs):
            self.assertNotIn('shell', kwargs)
            self.assertNotIn('--script', args)
            self.assertEqual(args[-1], '127.0.0.1/32')
            self.assertIn('-sV', args)
            self.assertIn('--version-intensity', args)
            self.assertEqual(args[args.index('--version-intensity') + 1], '7')
            Path(args[args.index('-oX') + 1]).write_text('<nmaprun/>')
            return type('Result', (), {'returncode': 0})()
        with patch('tracegrid.tools.network.nmap.resolve_binary', return_value='fixture-nmap'), patch('tracegrid.tools.network.nmap.subprocess.run', side_effect=run):
            self.assertTrue(nmap_scan('127.0.0.1/32', [80])['available'])
    def test_http_head_redacts_cookie_and_never_follows_redirects(self):
        response = type('Response', (), {'status': 302, 'getheaders': lambda _: [('Server', 'fixture'), ('Set-Cookie', 'private'), ('Location', 'https://external.invalid')]})()
        with patch('tracegrid.tools.network.services.http.client.HTTPConnection') as connection:
            connection.return_value.getresponse.return_value = response
            record = http_headers('127.0.0.1', 80, .5)
            connection.return_value.request.assert_called_once()
            self.assertEqual(connection.return_value.request.call_args.args[:2], ('HEAD', '/'))
            self.assertEqual(record['headers'], {'server': 'fixture'})
            self.assertEqual(review_service('http_headers', record, 'E1')['status'], 'unknown')
    def test_model_planner_contract_rejects_text_instead_of_a_plan(self):
        class Model:
            def respond(self, inputs, tools):
                self.inputs, self.tools = inputs, tools
                return [{'type': 'function_call', 'name': 'submit_network_plan', 'arguments': json.dumps(default_plan())}]
        model = Model()
        self.assertEqual(plan_network(model, validate_request(self.request()), []), default_plan())
        self.assertNotIn('target', model.tools[0]['parameters']['properties']['steps']['items']['properties'])
        self.assertIn('发现 Web', model.inputs[-1]['content'])


if __name__ == '__main__':
    unittest.main()
