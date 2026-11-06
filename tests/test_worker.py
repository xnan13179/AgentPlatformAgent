import ast
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tracegrid.worker.config import WorkerSettings


class WorkerBoundaryTests(unittest.TestCase):
    def test_worker_profile_has_no_network_allowlist(self):
        with tempfile.TemporaryDirectory() as folder:
            profile = Path(folder) / 'worker.json'
            profile.write_text(json.dumps({'agentId': 'a', 'token': 'fixture-token-' * 4,
                'serverUrl': 'http://127.0.0.1:8766', 'dataDir': folder}), encoding='utf-8')
            with patch.dict('os.environ', {'TRACEGRID_WORKER_CONFIG': str(profile)}):
                settings = WorkerSettings.load()
            self.assertEqual(settings.agent_id, 'a')
            self.assertFalse(hasattr(settings, 'allowed_scopes'))

    def test_collector_entry_does_not_import_model_transport(self):
        result = subprocess.run([sys.executable, '-c',
            "import sys; import tracegrid.worker.collector; assert not any(name.startswith('tracegrid.model') for name in sys.modules)"],
            capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))

    def test_remote_center_requires_https_and_credential_free_url(self):
        with tempfile.TemporaryDirectory() as folder:
            for url in ('http://10.0.0.1:8766', 'https://user:pass@center.example', 'https://center.example/path', 'ftp://center.example'):
                with self.assertRaises(ValueError):
                    WorkerSettings('a', 'fixture-token-' * 4, url, Path(folder)).validate()
            WorkerSettings('a', 'fixture-token-' * 4, 'https://center.example', Path(folder)).validate()


if __name__ == '__main__':
    unittest.main()
