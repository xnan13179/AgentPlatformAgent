import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from tracegrid.application.runtime import Runtime
from tracegrid.config import Settings
from tracegrid.storage.runs import RunStore
from tracegrid.transport.http import make_server


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        settings = Settings(token='fixture-local-token-' * 3, port=0, data_dir=Path(self.temp.name))
        self.token = settings.token
        runtime = Runtime(RunStore(settings.data_dir), None, inventory=lambda _: {
            'hostname': 'fixture-host', 'os': 'fixture-os', 'addresses': ['127.0.0.1'], 'notes': []}, health=lambda *_: [])
        self.server = make_server(settings, runtime)
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join()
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


if __name__ == '__main__':
    unittest.main()
