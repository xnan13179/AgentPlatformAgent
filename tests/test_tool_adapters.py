"""Synthetic process outputs only: tests never run external scanners or probe hosts."""
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch
from tracegrid.tools.network.port_scanners import naabu_scan, zmap_scan, parse_naabu
from tracegrid.tools.network.nuclei import nuclei_baseline, parse_results, TEMPLATE, TEMPLATE_ID
from tracegrid.tools.network.registry import NetworkTools
from tracegrid.domain.network.plan import default_plan, validate_plan
from tracegrid.domain.network.review import review_service


class AdapterTests(unittest.TestCase):
    def setUp(self):
        # Isolate installed SDKs so synthetic CLI process fixtures never execute real binaries.
        self.patches = [patch('tracegrid.tools.network.port_scanners.sdk_execute', return_value=None),
                        patch('tracegrid.tools.network.nuclei.sdk_execute', return_value=None)]
        for value in self.patches:
            value.start(); self.addCleanup(value.stop)
    def test_naabu_scopes_input_limits_rate_and_filters_output(self):
        def execute(args, **kwargs):
            self.assertNotIn('shell', kwargs)
            self.assertEqual(Path(args[args.index('-list') + 1]).read_text().strip(), '10.0.0.0/30')
            self.assertEqual(args[args.index('-rate') + 1], '30')
            self.assertEqual(args[args.index('-s') + 1], 'c')
            Path(args[args.index('-o') + 1]).write_text('\n'.join(json.dumps(record) for record in [
                {'ip': '10.0.0.1', 'port': 80}, {'ip': '8.8.8.8', 'port': 80}, {'ip': '10.0.0.1', 'port': 22}]))
            return subprocess.CompletedProcess(args, 0)
        with patch('tracegrid.tools.network.port_scanners.executable', return_value='fixture-naabu'), patch('tracegrid.tools.network.port_scanners.subprocess.run', side_effect=execute):
            record = naabu_scan('10.0.0.0/30', [80], .5)
        self.assertEqual(record['hosts'], [{'ip': '10.0.0.1', 'services': [{'port': 80, 'status': 'open'}]}])

    def test_zmap_never_defaults_to_internet_scan_and_rejects_loopback(self):
        def execute(args, **kwargs):
            self.assertEqual(Path(args[args.index('-w') + 1]).read_text().strip(), '10.0.0.0/30')
            self.assertEqual(Path(args[args.index('-b') + 1]).read_text(), '')
            self.assertEqual(args[args.index('-n') + 1], '4')
            self.assertEqual(args[args.index('-p') + 1], '443')
            Path(args[args.index('-o') + 1]).write_text('saddr\n10.0.0.1\n8.8.8.8\n')
            return subprocess.CompletedProcess(args, 0)
        with patch('tracegrid.tools.network.port_scanners.platform.system', return_value='Linux'), patch('tracegrid.tools.network.port_scanners.executable', return_value='fixture-zmap'), patch('tracegrid.tools.network.port_scanners.subprocess.run', side_effect=execute) as runner:
            record = zmap_scan('10.0.0.0/30', [443])
            self.assertEqual([host['ip'] for host in record['hosts']], ['10.0.0.1'])
            self.assertEqual(zmap_scan('127.0.0.1/32', [443])['status'], 'skipped')
            self.assertEqual(runner.call_count, 1)

    def test_nuclei_uses_only_project_head_template_and_keeps_no_match_unknown(self):
        def execute(args, **kwargs):
            self.assertEqual(args[args.index('-t') + 1], str(TEMPLATE))
            self.assertIn('-ni', args)
            self.assertIn('-dr', args)
            Path(args[args.index('-o') + 1]).write_text('')
            return subprocess.CompletedProcess(args, 0)
        with patch('tracegrid.tools.network.nuclei.executable', return_value='fixture-nuclei'), patch('tracegrid.tools.network.nuclei.subprocess.run', side_effect=execute):
            record = nuclei_baseline('10.0.0.1', 8080, .5)
        self.assertTrue(record['available'])
        self.assertEqual(review_service('nuclei_baseline', record, 'E1')['status'], 'unknown')
        self.assertIn('method: HEAD', TEMPLATE.read_text())
        self.assertNotIn('redirects: true', TEMPLATE.read_text())
        with self.assertRaises(ValueError):
            parse_results(json.dumps({'template-id': TEMPLATE_ID, 'matched-at': 'http://8.8.8.8:8080/'}), '10.0.0.1', 8080)

    def test_missing_tools_never_create_hosts_or_pass_health(self):
        with patch('tracegrid.tools.network.port_scanners.executable', return_value=None), patch('tracegrid.tools.network.nuclei.executable', return_value=None):
            self.assertEqual(naabu_scan('10.0.0.0/30', [80], .5)['hosts'], [])
            record = nuclei_baseline('10.0.0.1', 80, .5)
            self.assertEqual(record['status'], 'skipped')
            self.assertEqual(review_service('nuclei_baseline', record, 'E1')['status'], 'unknown')

    def test_sdk_timeout_preserves_unknown_and_never_runs_arbitrary_args(self):
        from tracegrid.tools.network.sdk import sdk_execute
        with patch('tracegrid.tools.network.sdk.executable', return_value='fixture-sdk'), patch('tracegrid.tools.network.sdk.subprocess.run', side_effect=subprocess.TimeoutExpired('fixture-sdk', 30)) as runner:
            record = sdk_execute('naabu', '10.0.0.0/30', [80], .5)
        self.assertEqual(record['status'], 'unknown')
        self.assertEqual(runner.call_args.args[0], ['fixture-sdk'])
        self.assertEqual(json.loads(runner.call_args.kwargs['input'])['scope'], '10.0.0.0/30')

    def test_registry_enforces_scope_before_invoking_any_adapter(self):
        request = {'scope': '10.0.0.0/30', 'ports': [80], 'timeout': .5}
        with patch('tracegrid.tools.network.registry.nuclei_baseline') as runner:
            with self.assertRaises(ValueError): NetworkTools().execute('nuclei_baseline', request, '8.8.8.8', [80])
            with self.assertRaises(ValueError): NetworkTools().execute('nuclei_baseline', request, '10.0.0.1', [443])
            runner.assert_not_called()

    def test_fallback_uses_installed_alternative_and_normalizes_probe_dependencies(self):
        plan = default_plan([{'id': 'naabu_discovery', 'available': True}, {'id': 'nuclei_baseline', 'available': True}])
        self.assertEqual(plan['steps'][0]['tool'], 'neighbor_inventory')
        self.assertIn('naabu_discovery', [step['tool'] for step in plan['steps']])
        self.assertIn('nuclei_baseline', [s['tool'] for s in plan['steps']])
        tcp = next(s['id'] for s in plan['steps'] if s['tool'] == 'tcp_connect')
        self.assertLess([s['tool'] for s in plan['steps']].index('tcp_connect'),
                        [s['tool'] for s in plan['steps']].index('nuclei_baseline'))


if __name__ == '__main__':
    unittest.main()
