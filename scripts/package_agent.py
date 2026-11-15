"""Create a platform-specific migration directory using an allowlist, never copying .local data or credentials."""
import json
from pathlib import Path
import platform
import shutil
import sys
import argparse
import tarfile

ROOT = Path(__file__).resolve().parents[1]


def package(target=None):
    host = ('windows' if platform.system() == 'Windows' else 'linux') + '/' + ('arm64' if platform.machine().lower() in ('aarch64', 'arm64') else 'amd64')
    target = target or host
    output = ROOT / 'bundle' / ('tracegrid-' + target.replace('/', '-'))
    if output.exists():
        raise SystemExit('Bundle already exists; move it before packaging again: ' + str(output))
    output.mkdir(parents=True)
    for name in ('tracegrid', 'skills', 'scripts', 'docs', 'tools', 'deploy', 'config'):
        if not (ROOT / name).is_dir():
            continue
        shutil.copytree(ROOT / name, output / name, ignore=shutil.ignore_patterns('__pycache__', '*.pyc', 'bin', 'share'))
    for name in ('README.md', 'pyproject.toml', '.gitignore'):
        shutil.copy2(ROOT / name, output / name)
    local = ROOT / '.local/tools' / ('' if target == host else target.replace('/', '-'))
    for name in ('bin', 'share', 'nmap'):
        source = local / name
        if source.exists():
            destination = output / 'tools' / ('bin' if name == 'nmap' else name)
            shutil.copytree(source, destination, dirs_exist_ok=True, symlinks=True)
    # SDK workers supersede the optional standalone CLIs; avoid shipping duplicate engines.
    for name in ('naabu', 'nuclei'):
        suffix = '.exe' if target.startswith('windows/') else ''
        if (output / 'tools/bin' / ('tracegrid-' + name + '-sdk' + suffix)).exists():
            duplicate = output / 'tools/bin' / (name + suffix)
            if duplicate.exists(): duplicate.unlink()
    # Old Windows Nmap layouts contain an uninstaller, which is not a runtime dependency.
    for path in (output / 'tools/bin').glob('*uninstall*'):
        if path.is_file(): path.unlink()
    record = local / 'build-record.json'
    if record.exists(): shutil.copy2(record, output / 'tools/build-record.json')
    import hashlib
    hashes = {str(file.relative_to(output)).replace('\\', '/'): hashlib.sha256(file.read_bytes()).hexdigest()
              for file in (output / 'tools/bin').glob('*') if file.is_file()} if (output / 'tools/bin').exists() else {}
    (output / 'tools/checksums.json').write_text(json.dumps(hashes, indent=2), encoding='utf-8')
    metadata = {'target': target,
                'pythonRequired': '>=3.10', 'containsSecrets': False,
                'note': 'Provision this collector in AgentPlatformServer and save its private .local/worker.json on the target; do not migrate a virtualenv.'}
    (output / 'bundle.json').write_text(json.dumps(metadata, indent=2))
    if target.startswith('linux/'):
        # Windows cannot express executable Unix permission bits; set them in the migration archive.
        def permissions(info):
            if info.isfile() and ('/tools/bin/' in info.name or info.name.endswith(('.sh', '/share/lynis/lynis'))):
                info.mode = 0o755
            return info
        with tarfile.open(str(output) + '.tar.gz', 'w:gz') as archive:
            archive.add(output, arcname=output.name, filter=permissions)
    print(output)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', choices=['windows/amd64', 'linux/amd64', 'linux/arm64'])
    package(parser.parse_args().target)
