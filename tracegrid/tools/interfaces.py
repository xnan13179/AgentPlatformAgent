"""Read deployment-host interface prefixes. This does not send discovery packets."""
import ipaddress
import json
import platform
import subprocess
from ..domain.scope import ALLOWED, MAX_NETWORK_ADDRESSES


def normalize(rows):
    values = []
    for row in rows:
        try:
            interface = ipaddress.ip_interface(f"{row['ip']}/{row['prefix']}")
        except (KeyError, ValueError, TypeError):
            continue
        if interface.version != 4 or interface.ip.is_loopback or not any(interface.network.subnet_of(allowed) for allowed in ALLOWED):
            continue
        values.append({'name': str(row.get('name', ''))[:100], 'ip': str(interface.ip),
                       'cidr': str(interface.network), 'prefix': interface.network.prefixlen,
                       'defaultRoute': bool(row.get('defaultRoute')), 'addresses': interface.network.num_addresses,
                       'scanAllowed': interface.network.num_addresses <= MAX_NETWORK_ADDRESSES})
    return sorted(values, key=lambda item: (not item['defaultRoute'], item['name'], item['ip']))


def local_interfaces():
    try:
        if platform.system() == 'Windows':
            command = "$OutputEncoding=[Console]::OutputEncoding=[Text.UTF8Encoding]::new(); $routes=@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InterfaceIndex); @(Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred | ForEach-Object { @{name=$_.InterfaceAlias; ip=$_.IPAddress; prefix=$_.PrefixLength; defaultRoute=($routes -contains $_.InterfaceIndex)} }) | ConvertTo-Json -Compress"
            result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', command],
                                    capture_output=True, timeout=15, creationflags=0x08000000)
            if result.returncode: raise ValueError('Interface read failed')
            rows = json.loads(result.stdout.decode('utf-8-sig') or '[]')
            rows = rows if isinstance(rows, list) else [rows]
        else:
            addresses = subprocess.run(['ip', '-j', '-4', 'address', 'show', 'up'], capture_output=True, timeout=5)
            routes = subprocess.run(['ip', '-j', '-4', 'route', 'show', 'default'], capture_output=True, timeout=5)
            if addresses.returncode: raise ValueError('Interface read failed')
            defaults = {item.get('dev') for item in json.loads(routes.stdout or b'[]')} if not routes.returncode else set()
            rows = [{'name': item['ifname'], 'ip': address['local'], 'prefix': address['prefixlen'], 'defaultRoute': item['ifname'] in defaults}
                    for item in json.loads(addresses.stdout) for address in item.get('addr_info', []) if address.get('family') == 'inet']
        return {'available': True, 'interfaces': normalize(rows), 'maxAddresses': MAX_NETWORK_ADDRESSES,
                'batchSize': 64, 'method': '本机操作系统网卡与路由接口'}
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired):
        return {'available': False, 'interfaces': [], 'reason': '无法读取 Agent 网卡信息；请输入内网 IP/CIDR'}
