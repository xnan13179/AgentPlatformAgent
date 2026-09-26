"""Explicit synthetic desktop-test worker; never invokes Windows commands."""
import os
import time
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from honeyagent.store import Store
from inventory_fixtures import ROWS

store = Store(os.environ['DATABASE_URL'])
failed_once = False


def collect(stage):
    global failed_once
    if stage == 'services' and not failed_once:
        failed_once = True
        raise ValueError('synthetic route reader failure')
    return ROWS[stage]


try:
    while True:
        store.work_once('inventory-desktop-fixture')
        store.inventory_once(collect)
        store.analyze_once()
        time.sleep(0.3)
finally:
    store.close()
