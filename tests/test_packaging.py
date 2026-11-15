import importlib.util
import io
from contextlib import redirect_stdout
from pathlib import Path
import tempfile
import unittest


class PackagingTests(unittest.TestCase):
    def test_bundle_allowlist_copies_code_and_tool_runtime_without_private_state(self):
        spec = importlib.util.spec_from_file_location('package_agent', Path(__file__).resolve().parents[1] / 'scripts/package_agent.py')
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ('tracegrid', 'skills', 'scripts', 'docs', 'tools/sdk', 'deploy'):
                (root / name).mkdir(parents=True)
                (root / name / 'source.txt').write_text('synthetic source')
            for name in ('README.md', 'pyproject.toml', '.gitignore'):
                (root / name).write_text('synthetic config')
            for name in ('.local/settings.json', '.local/data/evidence.json', '.venv/token.txt'):
                file = root / name; file.parent.mkdir(parents=True, exist_ok=True); file.write_text('PRIVATE-SENTINEL')
            runtime = root / '.local/tools/bin'
            runtime.mkdir(parents=True)
            (runtime / 'synthetic-sdk').write_text('synthetic runtime')
            module.ROOT = root
            with redirect_stdout(io.StringIO()): module.package()
            output = next((root / 'bundle').iterdir())
            self.assertTrue((output / 'tools/sdk/source.txt').is_file())
            self.assertTrue((output / 'tools/bin/synthetic-sdk').is_file())
            self.assertTrue((output / 'deploy/source.txt').is_file())
            self.assertFalse((output / '.local').exists())
            self.assertFalse((output / '.venv').exists())
            self.assertFalse(any('PRIVATE-SENTINEL' in file.read_text() for file in output.rglob('*') if file.is_file()))
            with self.assertRaises(SystemExit): module.package()


if __name__ == '__main__': unittest.main()
