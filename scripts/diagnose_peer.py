"""Explicit manual diagnosis of one private peer and optional known reachable control; never an ordinary test."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tracegrid.domain.scope import validate_request
from tracegrid.tools.network.registry import NetworkTools


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', required=True, help='Known private peer IP; CIDR ranges are not accepted')
    parser.add_argument('--control', help='Optional known reachable private IP, e.g. local gateway')
    parser.add_argument('--timeout', type=float, default=2)
    args = parser.parse_args()
    requests = []
    for address in filter(None, [args.target, args.control]):
        request = validate_request({'requestId': 'manual-peer-diagnosis', 'mode': 'network', 'scope': address,
                                    'approved': True, 'timeout': args.timeout})
        if not request['scope'].endswith('/32'): parser.error('Specify one peer IP, not a subnet')
        requests.append(request)
    tools = NetworkTools()
    folder = ROOT / '.local/validation-known-peer'; folder.mkdir(parents=True, exist_ok=True)
    path = folder / (time.strftime('%Y%m%d-%H%M%S') + '-peer.jsonl')
    operators = ['neighbor_inventory', 'arp_probe', 'icmp_echo', 'tcp_connect', 'udp_discovery', 'nmap_discovery', 'naabu_discovery', 'dns_ptr']
    def collect(request, tool):
        target, started = request['scope'][:-3], time.monotonic()
        ports = request['udpPorts'] if tool == 'udp_discovery' else request['ports'] if tool == 'tcp_connect' else []
        try:
            result = tools.execute(tool, request, target, ports)
        except Exception as error:
            result = {'available': False, 'status': 'unknown', 'hosts': [], 'errorType': type(error).__name__}
        return {'target': target, 'tool': tool, 'seconds': round(time.monotonic() - started, 2), 'result': result}
    print('Evidence:', path, flush=True)
    with path.open('w', encoding='utf-8') as output, ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(collect, request, tool) for request in requests for tool in operators]
        for future in as_completed(futures):
            record = future.result()
            output.write(json.dumps(record, ensure_ascii=False) + '\n'); output.flush()
            print(json.dumps(record, ensure_ascii=False), flush=True)
    print('Saved:', path, flush=True)


if __name__ == '__main__': main()
