"""Synthetic recovery fixtures: no collectors, private settings or model calls."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from tracegrid.application.operations import evidence, node, operation
from tracegrid.application.runtime import Runtime
from tracegrid.domain.run_state import retryable
from tracegrid.domain.scope import validate_request
from tracegrid.storage.runs import RunStore


class NoProbes:
    def capabilities(self):
        return []

    def execute(self, *_):
        raise AssertionError('completed discovery and empty service checks must not probe')


def saved_run():
    run = {'id': 'recovery-fixture', 'revision': 3, 'status': 'failed', 'phase': 'collecting',
           'request': validate_request({'requestId': 'fixture', 'mode': 'network', 'scope': '10.0.0.0/24',
                                        'ports': [80], 'approved': True}),
           'processed': 1, 'total': 4, 'analysisDone': False, 'summary': '', 'error': '旧版执行失败',
           'operations': [], 'evidence': [],
           'plan': {'summary': 'synthetic', 'source': 'fixture', 'steps': [
               {'id': tool, 'tool': tool, 'dependsOn': [], 'reason': 'synthetic'}
               for tool in ('tcp_connect', 'tls_certificate', 'ssh_banner', 'exposure_review')]},
           'stepResults': {'tcp_connect': {'status': 'completed', 'cursor': 1, 'failures': 0, 'units': []},
                           'tls_certificate': {'status': 'running', 'cursor': 0, 'failures': 0, 'units': []}},
           'progress': {'tool': 'tls_certificate', 'label': 'TLS 证书与协议检查', 'completed': 0, 'total': 0}}
    ref = evidence(run, 'synthetic', {'target': '10.0.0.2', 'ports': [{'port': 80, 'status': 'open'}]})
    operation(run, 'synthetic asset', 'fixture', change={'node': node('10.0.0.2', open_ports=[80])}, evidence=ref)
    return run


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.store = RunStore(self.folder.name)
        self.runtime = Runtime(self.store, None, network_tools=NoProbes())
        self.addCleanup(self.join_worker)

    def join_worker(self):
        worker = self.runtime.workers.get('recovery-fixture')
        if worker:
            worker.join(3)
            self.assertFalse(worker.is_alive())

    def resume(self):
        self.runtime.command('recovery-fixture', 'resume')
        self.join_worker()
        return self.store.get('recovery-fixture')

    def test_legacy_failure_resumes_empty_tls_without_repeating_discovery(self):
        before = saved_run()
        self.store.create(before)
        after = self.resume()
        self.assertEqual(after['status'], 'completed')
        self.assertEqual(after['processed'], after['total'])
        self.assertEqual(after['stepResults']['tls_certificate']['status'], 'skipped')
        self.assertEqual(after['stepResults']['ssh_banner']['status'], 'skipped')
        self.assertEqual(after['evidence'][:len(before['evidence'])], before['evidence'])
        self.assertEqual(after['operations'][:len(before['operations'])], before['operations'])
        self.assertEqual(after['failureHistory'][0]['error'], before['error'])
        self.assertEqual(after['request'], before['request'])
        self.assertFalse(retryable(after))
        with self.assertRaises(ValueError):
            self.runtime.command(after['id'], 'resume')

    def test_new_empty_service_steps_never_persist_running_zero_batches(self):
        before = saved_run()
        del before['stepResults']['tls_certificate']
        self.store.create(before)
        snapshots = []
        write = self.store._write
        def track(run):
            snapshots.append(copy.deepcopy(run))
            write(run)
        with patch.object(self.store, '_write', side_effect=track):
            after = self.resume()
        self.assertEqual(after['status'], 'completed')
        for run in snapshots:
            for tool in ('tls_certificate', 'ssh_banner'):
                state = run['stepResults'].get(tool)
                if state:
                    self.assertEqual(state['status'], 'skipped')

    def test_failure_diagnostics_exclude_exception_text_and_retry_keeps_evidence(self):
        before = saved_run()
        self.store.create(before)
        original = self.store.update
        interrupted = False
        def interrupt_once(ident, change):
            def apply(run):
                nonlocal interrupted
                change(run)
                if not interrupted and run['stepResults']['tls_certificate']['status'] == 'skipped':
                    interrupted = True
                    raise PermissionError('PRIVATE-CREDENTIAL-SENTINEL')
            return original(ident, apply)
        with patch.object(self.store, 'update', side_effect=interrupt_once):
            failed = self.resume()
        self.assertEqual(failed['status'], 'failed')
        self.assertEqual(failed['failure']['errorType'], 'PermissionError')
        self.assertEqual(failed['failure']['tool'], 'tls_certificate')
        self.assertTrue(failed['failure']['source']['line'])
        self.assertNotIn('PRIVATE-CREDENTIAL-SENTINEL', json.dumps(failed))
        self.assertEqual(failed['evidence'], before['evidence'])
        self.assertTrue(retryable(failed))
        self.assertEqual(self.resume()['status'], 'completed')

    def test_cancelled_and_non_network_failures_cannot_restart(self):
        for status, mode in (('cancelled', 'network'), ('completed', 'network'), ('failed', 'local')):
            run = saved_run()
            run['status'], run['request']['mode'] = status, mode
            self.assertFalse(retryable(run))
            self.store.runs[run['id']] = run
            with self.assertRaises(ValueError):
                self.runtime.command(run['id'], 'resume')

    def test_persistent_storage_failure_cannot_relaunch_workers_in_a_loop(self):
        before = saved_run()
        before['status'] = 'running'
        self.store.create(before)
        with patch.object(self.store, 'update', side_effect=PermissionError('synthetic permanent failure')), patch.object(self.runtime, '_launch') as launch:
            with self.assertRaises(PermissionError):
                self.runtime._execute(before['id'])
        launch.assert_not_called()
        self.assertEqual(self.store.get(before['id'])['evidence'], before['evidence'])

    def test_unsupported_checks_skip_and_continue_to_other_protocols_and_review(self):
        for unavailable in (True, False):
            with self.subTest(preflight_unavailable=unavailable):
                calls = []
                class Tools:
                    def capabilities(self):
                        return [{'id': 'http_headers', 'available': not unavailable, 'reason': 'synthetic platform unsupported'}]
                    def execute(self, tool, request, target, ports):
                        calls.append(tool)
                        if tool == 'http_headers':
                            raise NotImplementedError('synthetic unsupported')
                        if tool == 'ssh_banner':
                            return {'available': True, 'status': 'completed', 'target': target,
                                    'port': ports[0], 'banner': 'SSH-2.0-fixture'}
                        raise AssertionError('discovery must not repeat')
                before = saved_run()
                before['operations'][0]['change']['node']['openPorts'] = [22, 80]
                before['plan']['steps'].insert(1, {'id': 'http', 'tool': 'http_headers', 'dependsOn': [], 'reason': 'synthetic'})
                before['total'] = 5
                self.store.runs.clear()
                self.store.create(before)
                self.runtime.network.tools = Tools()
                after = self.resume()
                self.assertEqual(after['status'], 'partial')
                self.assertEqual(after['processed'], 5)
                self.assertEqual(after['stepResults']['http']['status'], 'skipped')
                self.assertEqual(after['stepResults']['ssh_banner']['status'], 'completed')
                self.assertEqual(after['stepResults']['exposure_review']['status'], 'completed')
                self.assertEqual(calls, ['ssh_banner'] if unavailable else ['http_headers', 'ssh_banner'])
                self.assertIn('未计为检查通过', after['summary'])
                self.assertEqual(after['evidence'][:1], before['evidence'])

    def test_atomic_store_retries_brief_sharing_failure_and_retains_old_file_on_permanent_failure(self):
        before = saved_run()
        self.store.create(before)
        replace = Path.replace
        attempts = []
        def sharing_once(source, target):
            attempts.append(1)
            if len(attempts) == 1:
                raise PermissionError('synthetic sharing violation')
            return replace(source, target)
        with patch.object(Path, 'replace', sharing_once), patch('tracegrid.storage.runs.time.sleep'):
            updated = self.store.update(before['id'], lambda value: value.update(error='retained'))
        self.assertEqual(len(attempts), 2)
        with patch.object(Path, 'replace', side_effect=PermissionError('synthetic persistent failure')), patch('tracegrid.storage.runs.time.sleep'):
            with self.assertRaises(PermissionError):
                self.store.update(before['id'], lambda value: value.update(error='not committed'))
        self.assertEqual(self.store.get(before['id']), updated)
        self.assertEqual(json.loads((Path(self.folder.name) / (before['id'] + '.json')).read_text(encoding='utf-8')), updated)
