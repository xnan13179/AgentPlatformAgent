"""Build pinned Go tools from source inside this project. No downloaded executable is run."""
import argparse
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import platform

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = json.loads((ROOT / 'tools' / 'manifest.json').read_text(encoding='utf-8'))['tools']


def collect_licenses(source, destination, env):
    encoded = subprocess.check_output(['go', 'list', '-m', '-json', 'all'], cwd=source, env=env, text=True)
    decoder, modules = json.JSONDecoder(), []
    while encoded.strip():
        encoded = encoded.lstrip()
        module, length = decoder.raw_decode(encoded)
        encoded = encoded[length:]
        folder = module.get('Dir')
        if not folder or not module.get('Version'):
            continue
        licenses = []
        for pattern in ('LICENSE*', 'COPYING*', 'NOTICE*'):
            for item in Path(folder).glob(pattern):
                if item.is_file():
                    target = destination / module['Path'].replace('/', '_') / item.name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if target.exists():
                        target.chmod(target.stat().st_mode | stat.S_IWRITE)
                    shutil.copyfile(item, target)
                    licenses.append(str(target.relative_to(destination)))
        modules.append({'module': module['Path'], 'version': module['Version'], 'licenses': licenses})
    destination.mkdir(parents=True, exist_ok=True)
    (destination / 'modules.json').write_text(json.dumps(modules, indent=2), encoding='utf-8')


def build(names, cli=False, target=None):
    host = ('windows' if platform.system() == 'Windows' else 'linux') + '/' + ('arm64' if platform.machine().lower() in ('aarch64', 'arm64') else 'amd64')
    target = target or host
    output = ROOT / '.local' / 'tools' / ('' if target == host else target.replace('/', '-')) / 'bin'
    output.mkdir(parents=True, exist_ok=True)
    cache = ROOT / '.local' / 'build'
    env = {**os.environ, 'GOBIN': str(output), 'GOPATH': str(cache / 'go'),
           'GOCACHE': str(cache / 'go-cache'), 'GOTOOLCHAIN': 'auto', 'GOSUMDB': 'sum.golang.org'}
    env.update(GOOS=target.split('/')[0], GOARCH=target.split('/')[1], CGO_ENABLED='0')
    if not shutil.which('go'):
        raise SystemExit('Install the Go compiler first: https://go.dev/dl/')
    record = output.parent / 'build-record.json'
    built = json.loads(record.read_text()) if record.exists() else {}
    for name in names:
        tool = MANIFEST[name]
        print(f"Building {name} {tool['version']} from {tool['source']} ({'CLI' if cli else 'SDK'})", flush=True)
        binary_name = name if cli else 'tracegrid-' + name + '-sdk'
        binary = output / (binary_name + ('.exe' if target.startswith('windows/') else ''))
        if cli:
            subprocess.run(['go', 'install', '-trimpath', '-ldflags=-s -w', tool['module'] + '@' + tool['version']], env=env, cwd=ROOT, check=True)
        else:
            source = ROOT / 'tools/sdk' / name
            subprocess.run(['go', 'mod', 'tidy'], env=env, cwd=source, check=True)
            subprocess.run(['go', 'build', '-trimpath', '-ldflags=-s -w', '-o', str(binary), '.'], env=env, cwd=source, check=True)
            collect_licenses(source, output.parent / 'share/licenses' / binary_name, env)
        import hashlib
        built[binary_name] = {**tool, 'method': 'source-cli' if cli else 'source-sdk', 'target': target,
                       'sha256': hashlib.sha256(binary.read_bytes()).hexdigest()}
        record.write_text(json.dumps(built, indent=2), encoding='utf-8')
        print(f'Built {name}: {binary}', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tools', nargs='+', choices=['naabu', 'nuclei'], default=['naabu', 'nuclei'])
    parser.add_argument('--cli', action='store_true', help='Optional upstream standalone CLI instead of project SDK worker')
    parser.add_argument('--target', choices=['windows/amd64', 'linux/amd64', 'linux/arm64'])
    args = parser.parse_args()
    build(args.tools, args.cli, args.target)
