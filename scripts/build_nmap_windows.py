"""Build Nmap source with MSVC, no installer. Auxiliary headers/libs are retrieved from pinned upstream SVN."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]


def download_tree(url, directory):
    directory.mkdir(parents=True, exist_ok=True)
    html = urllib.request.urlopen(url, timeout=40).read().decode()
    for item in re.findall(r'href="([^"]+)"', html):
        if item in ('../', './') or item.startswith(('http:', 'https:', '/')):
            continue
        name = urllib.parse.unquote(item.rstrip('/'))
        if '/' in name or '\\' in name or name in ('.', '..'):
            raise ValueError('Invalid upstream path')
        if item.endswith('/'):
            download_tree(urllib.parse.urljoin(url, item), directory / name)
        elif not (directory / name).exists():
            urllib.request.urlretrieve(urllib.parse.urljoin(url, item), directory / name)


def build():
    if os.name != 'nt': raise SystemExit('Windows MSVC build only')
    spec = importlib.util.spec_from_file_location('linux_build', ROOT / 'scripts/build_tools_linux.py')
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    module.SOURCES.mkdir(parents=True, exist_ok=True)
    source = module.nmap_source()
    revision = module.MANIFEST['nmap']['windowsAuxRevision']
    auxiliary = module.SOURCES / 'nmap-mswin32-aux'
    print('Fetching pinned Nmap auxiliary SDK headers/libraries:', revision, flush=True)
    download_tree('https://svn.nmap.org/!svn/bc/' + revision + '/nmap-mswin32-aux/', auxiliary)
    vswhere = Path(os.environ.get('ProgramFiles(x86)', 'C:/Program Files (x86)')) / 'Microsoft Visual Studio/Installer/vswhere.exe'
    install = subprocess.check_output([str(vswhere), '-latest', '-products', '*', '-requires', 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64', '-property', 'installationPath'], text=True).strip()
    if not install: raise SystemExit('MSVC C++ build tools are required')
    msbuild = Path(install) / 'MSBuild/Current/Bin/MSBuild.exe'
    for library, build_dir in [('libpcre', 'build-pcre2'), ('libdnet-stripped', 'build-libdnet')]:
        args = ['cmake', '-S', str(source / library), '-B', str(source / 'mswin32' / build_dir), '-A', 'Win32', '-G', 'Visual Studio 17 2022', '-DCMAKE_POLICY_VERSION_MINIMUM=3.5']
        if library == 'libdnet-stripped': args += ['-DPacket_ROOT=' + str(auxiliary / 'Npcap')]
        subprocess.run(args, check=True)
    # The solution maps zlib to ReleaseWithoutAsm; building nmap.vcxproj alone loses that mapping.
    subprocess.run([str(msbuild), str(source / 'mswin32/nmap.sln'), '/t:nmap', '/m:2', '/verbosity:minimal', '/p:Configuration=Release', '/p:Platform=Win32', '/p:PlatformToolset=v143'], check=True)
    release = source / 'mswin32/Release'
    if not (release / 'nmap.exe').is_file(): raise ValueError('Nmap output missing')
    destination = ROOT / '.local/tools/nmap'
    destination.mkdir(parents=True, exist_ok=True)
    for item in release.iterdir():
        if item.is_file() and (item.suffix.lower() in ('.exe', '.dll', '.xsl') or item.name.startswith('nmap-')):
            shutil.copy2(item, destination / item.name)
    for folder in (auxiliary / 'OpenSSL/bin', source / 'libssh2/win32/Release_dll', source / 'libz/contrib/vstudio/vc16/x86/ZlibDllReleaseWithoutAsm'):
        for item in folder.glob('*.dll'): shutil.copy2(item, destination / item.name)
    # MSBuild data-copy steps vary; include fingerprint databases and Lua libraries explicitly.
    for name in ('nmap-services', 'nmap-service-probes', 'nmap-os-db', 'nmap-protocols', 'nmap-rpc', 'nmap-mac-prefixes', 'nse_main.lua', 'nselib', 'scripts'):
        item = source / name
        if item.is_dir(): shutil.copytree(item, destination / name, dirs_exist_ok=True)
        elif item.is_file(): shutil.copy2(item, destination / name)
    licenses = ROOT / '.local/tools/share/licenses/nmap'
    licenses.mkdir(parents=True, exist_ok=True)
    for name in ('LICENSE', 'COPYING'):
        if (source / name).is_file(): shutil.copy2(source / name, licenses / name)
    record = ROOT / '.local/tools/build-record.json'
    built = json.loads(record.read_text()) if record.exists() else {}
    built['nmap'] = {**module.MANIFEST['nmap'], 'method': 'source-msvc', 'target': 'windows/386',
                     'sha256': hashlib.sha256((destination / 'nmap.exe').read_bytes()).hexdigest()}
    record.write_text(json.dumps(built, indent=2))
    print('Built Nmap from source:', destination)


if __name__ == '__main__': build()
