"""Project-local tools take precedence; deployment never requires a globally installed binary."""
import os
from pathlib import Path
import platform
import shutil

ROOT = Path(__file__).resolve().parents[2]


def executable(name):
    suffix = '.exe' if platform.system() == 'Windows' else ''
    for folder in (ROOT / 'tools' / 'bin', ROOT / '.local' / 'tools' / 'bin', ROOT / '.local' / 'tools' / name):
        candidate = folder / (name + suffix)
        if candidate.is_file() and (suffix or os.access(candidate, os.X_OK)):
            return str(candidate)
    if name == 'lynis':
        candidate = ROOT / '.local' / 'tools' / 'share' / 'lynis' / 'lynis'
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which(name)
