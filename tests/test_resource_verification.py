"""Synthetic clues and protocol results; never send packets or read private settings."""
import tempfile
import unittest
from pathlib import Path
from tracegrid.application.network_execution import execute_unit, has_gaps
from tracegrid.application.network_projection import inventory, observe_hosts
from tracegrid.application.network_verification import candidate_targets, close_unreviewed, record_verification
from tracegrid.application.network_workflow import NetworkWorkflow
from tracegrid.domain.network.plan import validate_plan
from tracegrid.storage.runs import RunStore


def clues():
    run = {'id': 'fixture', 'operations': [], 'evidence': []}
    observe_hosts(run, 'neighbor_inventory', {'hosts': [{'ip': '10.0.0.2'}, {'ip': '10.0.0.3'}]}, 'cache')
    return run


class VerificationTests(unittest.TestCase):
    def test_verification_closes_only_its_own_batch_and_retains_raw_clues(self):
        run = clues()
        result = {'available': True, 'target': '10.0.0.2', 'verificationState': 'no_response'}
        record_verification(run, result, 'E-no-response', ['10.0.0.2'])
        assets = inventory(run)
        self.assertEqual(assets['asset-10-0-0-2']['verification']['state'], 'no_response')
        self.assertNotIn('verification', assets['asset-10-0-0-3'])
        self.assertEqual(candidate_targets(assets.values()), ['10.0.0.3'])
        # A failed later batch must not overwrite earlier review evidence.
        record_verification(run, {'available': False}, 'E-failed', ['10.0.0.3'])
        assets = inventory(run)
        self.assertEqual(assets['asset-10-0-0-2']['verification']['evidence'], 'E-no-response')
        self.assertEqual(assets['asset-10-0-0-3']['verification']['state'], 'limited')
        self.assertTrue(all(asset['observationState'] == 'candidate' for asset in assets.values()))
        self.assertEqual(candidate_targets(assets.values()), [])
        self.assertEqual(close_unreviewed(run), 0)

    def test_only_real_reply_upgrades_candidate_and_legacy_gaps_remain_explicit(self):
        run = clues()
        result = {'available': True, 'target': '10.0.0.2', 'verificationState': 'responded',
                  'hosts': [{'ip': '10.0.0.2', 'services': []}]}
        observe_hosts(run, 'response_verify', result, 'E-response')
        record_verification(run, result, 'E-response', ['10.0.0.2'])
        self.assertEqual(close_unreviewed(run), 1)
        assets = inventory(run)
        self.assertEqual(assets['asset-10-0-0-2']['observationState'], 'responded')
        self.assertEqual(assets['asset-10-0-0-2']['verification']['state'], 'responded')
        missing = assets['asset-10-0-0-3']['verification']
        self.assertEqual(missing['state'], 'not_checked')
        self.assertNotIn('evidence', missing, 'missing checks cannot be backfilled with fake evidence')

    def test_batch_no_response_is_finished_review_but_protocol_failure_is_partial(self):
        class Tools:
            def execute(self, tool, req, target, ports):
                limited = target.endswith('.3')
                return {'available': True, 'status': 'partial' if limited else 'completed',
                        'profile': 'response-verification', 'target': target, 'hosts': [],
                        'verificationState': 'limited' if limited else 'no_response',
                        'records': [{'available': True, 'ports': [{'port': 80, 'status': 'timeout'}]}]}
        request = {'scope': '10.0.0.0/24'}
        completed = execute_unit(Tools(), 'response_verify', request, {'targets': ['10.0.0.2'], 'ports': [80]})
        self.assertFalse(has_gaps(completed), 'no reply is a valid review result, never a positive liveness claim')
        partial = execute_unit(Tools(), 'response_verify', request, {'targets': ['10.0.0.2', '10.0.0.3'], 'ports': [80]})
        self.assertEqual(partial['status'], 'partial')
        self.assertTrue(has_gaps(partial))
        run = clues()
        record_verification(run, partial, 'E-batch', ['10.0.0.2', '10.0.0.3'])
        first, second = [op['result'] for op in run['operations'] if op['title'].startswith('资源线索复核 · ')]
        self.assertIn({'label': '资源线索复核结果', 'value': '已完成复核，本次未收到响应'}, first['facts'])
        self.assertIn({'label': '资源线索复核结果', 'value': '复核受限，未能完整检查'}, second['facts'])
        self.assertIn({'label': '检查目标', 'value': '10.0.0.2'}, first['facts'])

    def test_workflow_rechecks_discovered_candidates_not_every_silent_scope_address(self):
        class Tools:
            def __init__(self): self.verified = []
            def capabilities(self): return []
            def execute(self, tool, req, target, ports):
                if tool in ('neighbor_inventory', 'neighbor_refresh'):
                    return {'available': True, 'status': 'completed', 'hosts': [{'ip': '10.0.0.2'}, {'ip': '10.0.0.3'}]}
                if tool == 'response_verify':
                    self.verified.append(target)
                    return {'available': True, 'status': 'completed', 'profile': 'response-verification',
                            'target': target, 'verificationState': 'no_response', 'hosts': []}
                if tool == 'tcp_connect' and target == '10.0.0.3':
                    return {'available': True, 'status': 'completed', 'target': target, 'ports': [{'port': 80, 'status': 'closed'}]}
                return {'available': True, 'status': 'completed', 'target': target, 'hosts': [], 'ports': []}
        plan = validate_plan({'summary': 'synthetic', 'steps': [
            {'id': 'neighbors', 'tool': 'neighbor_inventory', 'dependsOn': [], 'reason': 'fixture'},
            {'id': 'tcp', 'tool': 'tcp_connect', 'dependsOn': ['neighbors'], 'reason': 'fixture'},
            {'id': 'verify', 'tool': 'response_verify', 'dependsOn': ['tcp'], 'reason': 'fixture'},
            {'id': 'review', 'tool': 'exposure_review', 'dependsOn': ['verify'], 'reason': 'fixture'}]})
        tools = Tools()
        with tempfile.TemporaryDirectory() as folder:
            store = RunStore(Path(folder))
            store.create({'id': 'fixture', 'status': 'running', 'revision': 1, 'request': {'requestId': 'fixture', 'scope': '10.0.0.0/29', 'ports': [80]},
                       'plan': plan, 'stepResults': {}, 'operations': [], 'evidence': [], 'processed': 0, 'total': len(plan['steps'])})
            self.assertTrue(NetworkWorkflow(store, None, lambda _: True, tools).execute('fixture'))
            run = store.get('fixture')
        self.assertEqual(tools.verified, ['10.0.0.2'])
        assets = inventory(run)
        self.assertEqual(assets['asset-10-0-0-2']['verification']['state'], 'no_response')
        self.assertEqual(assets['asset-10-0-0-3']['observationState'], 'responded')
        self.assertFalse(run['verificationIncomplete'])
        self.assertEqual(run['processed'], run['total'])
        self.assertTrue(any(item['method'] == 'response_verify' for item in run['evidence']))


if __name__ == '__main__': unittest.main()
