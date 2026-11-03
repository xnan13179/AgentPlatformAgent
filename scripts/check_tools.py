"""Inspect project tool resolution without running a scan or reading credentials."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tracegrid.tools.binaries import executable
from tracegrid.tools.network.registry import capabilities

for name in ('tracegrid-naabu-sdk', 'tracegrid-nuclei-sdk', 'nmap', 'naabu', 'nuclei', 'zmap', 'lynis'):
    print(name + ': ' + (executable(name) or 'not built/installed'))
for item in capabilities():
    print(('READY ' if item['available'] else 'UNAVAILABLE ') + item['id'] + ' ' + item.get('reason', ''))
