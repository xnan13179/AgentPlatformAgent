"""Observe the OS neighbour table without inventing online state or physical links."""
import ipaddress
import json
import platform
import subprocess


def normalize_neighbors(rows, scope):
    network = ipaddress.ip_network(scope)
    found = {}
    for row in rows:
        try:
            address = ipaddress.ip_address(row['ip'])
            mac = str(row.get('mac', '')).lower().replace('-', ':')
            state = str(row.get('state', '')).lower()
            octets = mac.split(':')
            if address not in network or network.prefixlen < 31 and address in (network.network_address, network.broadcast_address):
                continue
            if len(octets) != 6 or any(len(part) != 2 for part in octets) or int(octets[0], 16) & 1 or int(mac.replace(':', ''), 16) == 0:
                continue
            if state not in ('reachable', 'stale', 'delay', 'probe', 'permanent'):
                continue
            found[str(address)] = {'ip': str(address), 'mac': mac, 'neighborState': state, 'services': [],
                                   'observation': '操作系统邻居缓存；缓存条目不证明当前在线'}
        except (ValueError, TypeError, KeyError):
            continue
    return list(found.values())


def neighbor_inventory(scope):
    try:
        if platform.system() == 'Windows':
            command = "@(Get-NetNeighbor -AddressFamily IPv4 | ForEach-Object { @{ip=$_.IPAddress;mac=$_.LinkLayerAddress;state=[string]$_.State} }) | ConvertTo-Json -Compress"
            result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', command],
                                    capture_output=True, timeout=15, creationflags=0x08000000)
            if result.returncode:
                raise ValueError('neighbor inventory failed')
            rows = json.loads(result.stdout.decode('utf-8-sig') or '[]')
            rows = rows if isinstance(rows, list) else [rows]
        else:
            result = subprocess.run(['ip', '-j', '-4', 'neigh', 'show'], capture_output=True, timeout=5)
            if result.returncode:
                raise ValueError('neighbor inventory failed')
            rows = [{'ip': row.get('dst'), 'mac': row.get('lladdr'),
                     'state': (row.get('state') or [''])[0]} for row in json.loads(result.stdout or b'[]')]
        return {'available': True, 'status': 'completed', 'profile': 'os-neighbor-cache',
                'scope': scope, 'hosts': normalize_neighbors(rows, scope),
                'reason': '读取范围内的实际邻居缓存，之后以 ICMP/TCP 复核；不据此推断物理链路或当前在线'}
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired):
        return {'available': False, 'status': 'unknown', 'hosts': [], 'reason': '无法读取邻居缓存；继续主动发现'}
