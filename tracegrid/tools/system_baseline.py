"""Portable operational observations; never alters the host."""
import os
from pathlib import Path
import shutil


def system_baseline():
    root = Path(os.environ.get('SystemDrive', 'C:') + '\\') if os.name == 'nt' else Path('/')
    try:
        usage = shutil.disk_usage(root)
        return [{'check': 'disk-capacity', 'available': True, 'raw': {
            'path': str(root), 'total': usage.total, 'free': usage.free,
            'freePercent': round(usage.free * 100 / usage.total, 2)}}]
    except OSError:
        return [{'check': 'disk-capacity', 'available': False, 'reason': '磁盘容量无法读取'}]
