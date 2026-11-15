"""Explicit real deployment-network validation. Not part of ordinary tests; user must request a real scan."""
import argparse
import json
from pathlib import Path
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tracegrid.config import Settings
from tracegrid.storage.runs import RunStore
from tracegrid.application.runtime import Runtime
from tracegrid.model.assistant import EvidenceAssistant
from tracegrid.model.responses import ResponsesModel
from tracegrid.tools.interfaces import local_interfaces
from tracegrid.domain.scope import DEFAULT_TCP_PORTS


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scope', help='Approved RFC1918 IP or CIDR, <=16384 addresses; default is Agent deployment subnet')
    parser.add_argument('--ports', default=','.join(map(str, DEFAULT_TCP_PORTS)))
    parser.add_argument('--ai', action='store_true', help='Use configured real model for planning and evidence analysis')
    parser.add_argument('--seconds', type=int, default=1800, help='Manual validation time budget; pause and preserve evidence on expiry')
    args = parser.parse_args()
    interfaces = local_interfaces()
    scope = args.scope or (interfaces['interfaces'][0]['cidr'] if interfaces['interfaces'] else None)
    if not scope: raise SystemExit('No local private interface; specify --scope')
    assistant = EvidenceAssistant(ResponsesModel(Settings.load())) if args.ai else None
    store = RunStore(ROOT / '.local/validation-network')
    runtime = Runtime(store, assistant)
    run = runtime.create({'requestId': 'manual-real-' + str(uuid.uuid4()), 'mode': 'network', 'scope': scope,
                          'ports': list(map(int, args.ports.split(','))), 'timeout': .5, 'approved': True,
                          'analyze': args.ai, 'note': '对指定内网范围进行多路资源发现和只读体检。ARP、Nmap -Pn 多端口、ICMP、UDP设备协议和TCP独立发现后合并；不能以Ping结果过滤目标。记录工具失败及覆盖范围。'})
    ident, last = run['id'], None
    print('Real network run:', ident, scope, flush=True)
    for _ in range(args.seconds * 2):
        run = store.get(ident)
        current = run.get('progress', {})
        progress = (run['processed'], run['total'], run['status'], run.get('phase'), current.get('label'), current.get('completed'), current.get('total'))
        if progress != last: print('Progress:', progress, flush=True); last = progress
        if run['status'] in ('completed', 'partial', 'failed', 'cancelled'):
            print('Plan:', run.get('plan', {}).get('source'), flush=True)
            print('Evidence:', len(run['evidence']), 'Assessments:', sum(bool(op.get('assessment')) for op in run['operations']), flush=True)
            print('Result file:', store.root / (ident + '.json'), flush=True)
            if run['status'] == 'failed': raise SystemExit(run['error'])
            break
        time.sleep(.5)
    else:
        runtime.command(ident, 'pause')
        raise SystemExit('Validation timed out; evidence preserved and task paused')
