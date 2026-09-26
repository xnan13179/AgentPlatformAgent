"""Desktop acceptance fixture ONLY. No sockets are opened by this worker."""
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from honeyagent.store import Store
from honeyagent.worker import main

original = Store.collect_once


def synthetic_probe(ip, ports, timeout):
    time.sleep(0.3)
    return [{'port': p, 'status': ('open' if p == 22 else 'closed') if ip.endswith('.10') else 'timeout'} for p in ports]


Store.collect_once = lambda self: original(self, probe=synthetic_probe)
if __name__ == '__main__':
    main()
