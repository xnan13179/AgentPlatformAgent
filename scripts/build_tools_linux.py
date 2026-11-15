"""Linux source builds; all output stays in .local. System dependencies are installed separately."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = json.loads((ROOT / 'tools/manifest.json').read_text())['tools']
PREFIX = ROOT / '.local/tools'
SOURCES = ROOT / '.local/sources'


def run(args, cwd):
    subprocess.run(list(map(str, args)), cwd=cwd, check=True)


def clone(name):
    tool = MANIFEST[name]
    source = SOURCES / (name + '-' + tool['version'])
    if not source.exists():
        run(['git', 'clone', '--depth', '1', '--branch', tool['version'], tool['source'], source], ROOT)
    actual = subprocess.check_output(['git', 'describe', '--tags', '--exact-match'], cwd=source, text=True).strip()
    if actual != tool['version']:
        raise ValueError('Source version mismatch: ' + name)
    return source


def nmap_source():
    tool = MANIFEST['nmap']
    archive = SOURCES / ('nmap-' + tool['version'] + '.tar.bz2')
    if not archive.exists():
        urllib.request.urlretrieve(tool['source'], archive)
    expected = hashlib.sha256(archive.read_bytes()).hexdigest()
    if expected != tool['sha256']:
        raise ValueError('Nmap SHA256 mismatch; archive kept for inspection')
    source = SOURCES / ('nmap-' + tool['version'])
    if not source.exists():
        with tarfile.open(archive) as tar:
            for member in tar.getmembers():
                target = (SOURCES / member.name).resolve()
                if not target.is_relative_to(SOURCES.resolve()) or member.issym() or member.islnk():
                    raise ValueError('Unexpected source archive path')
            tar.extractall(SOURCES)
    return source


def build(names):
    if os.name == 'nt':
        raise SystemExit('Run this script on Linux; Windows Nmap requires the upstream MSVC toolchain.')
    SOURCES.mkdir(parents=True, exist_ok=True)
    (PREFIX / 'bin').mkdir(parents=True, exist_ok=True)
    for name in names:
        print('Building from source:', name, MANIFEST[name]['version'], flush=True)
        source = nmap_source() if name == 'nmap' else clone(name)
        if name == 'nmap':
            run(['./configure', '--prefix=' + str(PREFIX), '--without-zenmap', '--without-ncat', '--without-nping', '--without-ndiff'], source)
            run(['make', '-j2'], source)
            run(['make', 'install'], source)
        elif name == 'zmap':
            build_dir = source / 'build-tracegrid'
            run(['cmake', '-S', source, '-B', build_dir, '-DCMAKE_BUILD_TYPE=Release', '-DCMAKE_INSTALL_PREFIX=' + str(PREFIX), '-DWITH_REDIS=OFF'], source)
            run(['cmake', '--build', build_dir, '-j2'], source)
            run(['cmake', '--install', build_dir], source)
        else:
            share = PREFIX / 'share/lynis'
            shutil.copytree(source, share, dirs_exist_ok=True, ignore=shutil.ignore_patterns('.git'))
            binary = PREFIX / 'bin/lynis'
            if binary.exists() or binary.is_symlink():
                binary.unlink()
            binary.symlink_to('../share/lynis/lynis')
        license_dir = PREFIX / 'share/licenses' / name
        license_dir.mkdir(parents=True, exist_ok=True)
        for pattern in ('LICENSE*', 'COPYING*'):
            for license_file in source.glob(pattern):
                if license_file.is_file(): shutil.copy2(license_file, license_dir)
        record = PREFIX / 'build-record.json'
        built = json.loads(record.read_text()) if record.exists() else {}
        built[name] = {**MANIFEST[name], 'method': 'source', 'platform': 'Linux',
                       'arch': os.uname().machine, 'sha256': hashlib.sha256((PREFIX / 'bin' / name).read_bytes()).hexdigest()}
        record.write_text(json.dumps(built, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tools', nargs='+', choices=['nmap', 'zmap', 'lynis'], default=['nmap', 'zmap', 'lynis'])
    build(parser.parse_args().tools)
