import http.client
import json
import tempfile
import threading
import unittest
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch
from tracegrid.application.runtime import Runtime
from tracegrid.config import Settings
from tracegrid.storage.runs import RunStore
from tracegrid.transport.http import make_server


class HttpTests(unittest.TestCase):
    def setUp(self):
        interfaces = patch('tracegrid.transport.http.local_interfaces', return_value={'available': True, 'interfaces': []})
        interfaces.start(); self.addCleanup(interfaces.stop)
        self.temp = tempfile.TemporaryDirectory()
        settings = Settings(token='fixture-local-token-' * 3, port=0, data_dir=Path(self.temp.name))
        self.token = settings.token
        runtime = Runtime(RunStore(settings.data_dir), None, inventory=lambda _: {
            'hostname': 'fixture-host', 'os': 'fixture-os', 'addresses': ['127.0.0.1'], 'notes': []}, health=lambda *_: [])
        self.runtime = runtime
        self.server = make_server(settings, runtime)
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join()
        # A response can arrive before its worker exits; never remove storage beneath it.
        for ident, worker in list(self.runtime.workers.items()):
            if self.runtime.store.get(ident)['status'] == 'running':
                self.runtime.command(ident, 'cancel')
            worker.join(3)
            self.assertFalse(worker.is_alive())
        self.temp.cleanup()

    def request(self, path, body=None, token=True, origin=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
        headers = {'Content-Type': 'application/json'}
        if token:
            headers['Authorization'] = 'Bearer ' + self.token
        if origin:
            headers['Origin'] = origin
        connection.request('GET' if body is None else 'POST', path, None if body is None else json.dumps(body), headers)
        response = connection.getresponse()
        data = json.loads(response.read())
        connection.close()
        return response.status, data

    def test_auth_origin_and_status_do_not_expose_secrets(self):
        self.assertEqual(self.request('/v1/status', token=False)[0], 401)
        self.assertEqual(self.request('/v1/status', origin='https://foreign.invalid')[0], 403)
        status, data = self.request('/v1/status')
        self.assertEqual(status, 200)
        self.assertNotIn(self.token, json.dumps(data))
        self.assertNotIn('apiKey', data)

    def test_only_validated_tasks_are_created(self):
        status, data = self.request('/v1/runs', {'scope': '8.8.8.8', 'requestId': 'invalid', 'mode': 'tcp', 'approved': True})
        self.assertEqual(status, 400)
        status, data = self.request('/v1/runs', {'scope': '127.0.0.1', 'requestId': 'fixture-http'})
        self.assertEqual(status, 200)
        self.assertEqual(self.request('/v1/runs/' + data['id'])[0], 200)
        self.assertEqual(self.request('/v1/runs/not-existing')[0], 404)

    def test_chat_endpoint_returns_background_tasks_and_keeps_answer_compatibility(self):
        def chat(_run, _question, _history, actions):
            actions.allow_execution = True
            actions.call('start_security_task', {'mode': 'local', 'scope': None,
                         'requirement': '本机安全体检', 'extended': False})
            return '体检任务已启动'
        self.runtime.assistant = SimpleNamespace(chat=chat, answer=lambda *_: '合成证据分析')
        status, data = self.request('/v1/chat', {'requestId': 'fixture-chat', 'question': '请体检本机'})
        self.assertEqual(status, 200)
        self.assertEqual(data['answer'], data['text'])
        self.assertEqual(data['startedRuns'][0]['parentRunId'], data['run']['id'])
        self.assertEqual(data['startedRuns'][0]['request']['mode'], 'local')
        self.assertEqual(data['run']['evidence'][0]['method'], 'agent-task-dispatch')

    def test_run_chat_preserves_context_as_data_without_authorizing_it(self):
        contexts = []
        def chat(_run, question, _history, actions):
            contexts.append((question, actions.question, actions.context))
            return '请说明要扫描的目标'
        self.runtime.assistant = SimpleNamespace(chat=chat)
        run = self.runtime.create({'requestId': 'fixture-context', 'mode': 'chat'})
        status, data = self.request('/v1/runs/' + run['id'] + '/chat', {
            'question': '扫描一下', 'context': '当前选中资产地址：192.168.5.10'})
        self.assertEqual(status, 200)
        self.assertEqual(data['text'], '请说明要扫描的目标')
        self.assertEqual(contexts, [('扫描一下', '扫描一下', '当前选中资产地址：192.168.5.10')])
        self.assertEqual(data['startedRuns'], [])

    def test_existing_failed_network_snapshot_advertises_retry_and_accepts_resume(self):
        from test_failure_recovery import saved_run, NoProbes
        before = saved_run()
        self.runtime.network.tools = NoProbes()
        self.runtime.store.create(before)
        self.assertTrue(self.request('/v1/runs/' + before['id'])[1]['retryable'])
        with patch.object(self.runtime, '_launch'):
            status, resumed = self.request('/v1/runs/' + before['id'] + '/commands', {'action': 'resume'})
        self.assertEqual(status, 200)
        self.assertEqual(resumed['status'], 'running')
        self.assertEqual(resumed['evidence'], before['evidence'])
        self.assertFalse(resumed['retryable'])


if __name__ == '__main__':
    unittest.main()
