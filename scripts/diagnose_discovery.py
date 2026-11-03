"""Manual, real deployment-network diagnostics. Excluded from ordinary tests."""
import argparse
import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tracegrid.domain.scope import validate_request
from tracegrid.domain.network.batches import host_units
from tracegrid.tools.interfaces import local_interfaces
from tracegrid.tools.network.registry import NetworkTools
from tracegrid.application.network_execution import execute_unit


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scope', help='Approved private CIDR; defaults to primary deployment interface subnet')
    parser.add_argument('--ptr', action='store_true', help='Also query scoped reverse DNS records at <=32 queries/s')
    args = parser.parse_args()
    interfaces = local_interfaces()['interfaces']
    scope = args.scope or (interfaces[0]['cidr'] if interfaces else None)
    if not scope: raise SystemExit('No deployment interface; specify scope')
    request = validate_request({'requestId': 'manual-discovery', 'mode': 'network', 'scope': scope, 'approved': True, 'timeout': .8})
    tools = NetworkTools()
    folder = ROOT / '.local/validation-discovery'; folder.mkdir(parents=True, exist_ok=True)
    path = folder / (time.strftime('%Y%m%d-%H%M%S') + '.jsonl')
    print('Scope:', request['scope'], 'Evidence:', path, flush=True)
    for capability in tools.capabilities():
        if capability['id'] == 'nmap_host_probes': print('Raw probe capability:', capability, flush=True)
    with path.open('w', encoding='utf-8') as output:
        for tool in ['local_discovery', 'dns_cache'] + (['dns_ptr'] if args.ptr else []):
            units = host_units(request['scope'], []) if tool == 'dns_ptr' else [{'target': None, 'ports': []}]
            found = set()
            for index, unit in enumerate(units):
                started = time.monotonic()
                result = execute_unit(tools, tool, request, unit)
                output.write(json.dumps({'tool': tool, 'unit': index, 'seconds': round(time.monotonic() - started, 2), 'result': result}, ensure_ascii=False) + '\n')
                output.flush()
                found.update(host['ip'] for host in result.get('hosts', []))
                if index % 8 == 0 or result.get('hosts') or index + 1 == len(units):
                    print(tool, index + 1, '/', len(units), 'observed:', sorted(found), flush=True)
                    for host in result.get('hosts', []): print('Observation:', host, flush=True)
            print('Finished:', tool, 'observed:', len(found), flush=True)
