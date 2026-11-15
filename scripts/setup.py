"""Prepare a fresh checkout. Never copy private profiles or start a service."""
import argparse
import os
from pathlib import Path
import subprocess
import venv

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tools', choices=('none', 'sdk', 'all'), default='none',
                        help='Build optional scanners from pinned source; sdk needs Go; all also needs native build tools')
    args = parser.parse_args()
    environment = ROOT / '.venv'
    python = environment / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
    if not python.is_file():
        venv.EnvBuilder(with_pip=True).create(environment)
    subprocess.run([str(python), '-c', 'import tracegrid.worker.collector; print("Collector imports OK")'], cwd=ROOT, check=True)
    if args.tools != 'none':
        subprocess.run([str(python), str(ROOT / 'scripts/build_tools.py')], cwd=ROOT, check=True)
    if args.tools == 'all':
        script = 'build_nmap_windows.py' if os.name == 'nt' else 'build_tools_linux.py'
        subprocess.run([str(python), str(ROOT / 'scripts' / script)], cwd=ROOT, check=True)
    print('Environment ready. Provision .local/worker.json from the control center, then run:')
    print(str(python) + ' -m tracegrid.worker')
    if args.tools == 'none':
        print('Built-in protocol collectors are available. Optional scanners were NOT built; use --tools sdk or --tools all.')


if __name__ == '__main__':
    main()
