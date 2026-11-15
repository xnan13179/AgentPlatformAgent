"""OS DNS cache and bounded PTR queries. DNS names are candidates, never proof of a live host."""
import ipaddress
import json
from pathlib import Path
import platform
import secrets
import socket
import struct
import subprocess
from .udp_discovery import dns_name, read_name


def resolvers():
    try:
        if platform.system() == 'Windows':
            command = "@(Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { $_.ServerAddresses }) | ConvertTo-Json -Compress"
            result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', command],
                                    capture_output=True, timeout=10, creationflags=0x08000000)
            if result.returncode: return []
            rows = json.loads(result.stdout.decode('utf-8-sig') or '[]')
            rows = rows if isinstance(rows, list) else [rows]
        else:
            rows = [line.split()[1] for line in Path('/etc/resolv.conf').read_text().splitlines()
                    if line.split() and line.split()[0] == 'nameserver' and len(line.split()) > 1]
        return list(dict.fromkeys(str(ipaddress.IPv4Address(value)) for value in rows))[:4]
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return []


def cache_hosts(scope, rows):
    network, found = ipaddress.ip_network(scope), {}
    for row in rows:
        try:
            address = ipaddress.IPv4Address(row.get('Data'))
        except (ValueError, TypeError, ipaddress.AddressValueError):
            continue
        if address not in network or str(row.get('Type')).lower() not in ('1', 'a'):
            continue
        name = str(row.get('Entry') or row.get('Name') or '')[:253].rstrip('.')
        if not name: continue
        host = found.setdefault(str(address), {'ip': str(address), 'services': [], 'names': [], 'method': 'dns_cache'})
        if name not in host['names']: host['names'].append(name)
    return list(found.values())


def dns_cache(scope):
    if platform.system() != 'Windows':
        return {'available': False, 'status': 'skipped', 'hosts': [], 'reason': '当前系统未提供统一的 DNS 缓存读取接口；PTR 查询独立执行'}
    try:
        command = "$OutputEncoding=[Console]::OutputEncoding=[Text.UTF8Encoding]::new(); @(Get-DnsClientCache -ErrorAction Stop | Select-Object -First 4096 Entry,Data,Type) | ConvertTo-Json -Compress"
        result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', command],
                                capture_output=True, timeout=15, creationflags=0x08000000)
        if result.returncode: raise ValueError('DNS cache read failed')
        rows = json.loads(result.stdout.decode('utf-8-sig') or '[]')
        return {'available': True, 'status': 'completed', 'hosts': cache_hosts(scope, rows if isinstance(rows, list) else [rows]),
                'reason': '只登记授权范围内的系统 DNS A 缓存；历史名称线索，未确认当前在线'}
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {'available': False, 'status': 'unknown', 'hosts': [], 'reason': '无法读取系统 DNS 缓存；其他发现路径继续执行'}


def ptr_query(target, ident):
    reverse = ipaddress.IPv4Address(target).reverse_pointer
    return struct.pack('!6H', ident, 0x0100, 1, 0, 0, 0) + dns_name(reverse) + struct.pack('!HH', 12, 1)


def parse_ptr(data, target, ident):
    try:
        if not 12 <= len(data) <= 4096: return None
        transaction, flags, questions, answers, authorities, additionals = struct.unpack('!6H', data[:12])
        if transaction != ident or not flags & 0x8000 or flags & 0x7800 or flags & 0x0200 or questions != 1 or answers + authorities + additionals > 128:
            return None
        reverse, offset = read_name(data, 12)
        kind, cls = struct.unpack('!HH', data[offset:offset + 4]); offset += 4
        if reverse.lower() != ipaddress.IPv4Address(target).reverse_pointer or (kind, cls) != (12, 1): return None
        names = []
        for _ in range(answers):
            owner, offset = read_name(data, offset)
            kind, cls, ttl, length = struct.unpack('!HHIH', data[offset:offset + 10]); offset += 10
            end = offset + length
            if end > len(data): return None
            if kind == 12 and cls == 1 and owner.lower() == reverse.lower():
                name, consumed = read_name(data, offset)
                if consumed > end: return None
                if name: names.append(name[:253])
            offset = end
        return {'rcode': flags & 15, 'names': list(dict.fromkeys(names))[:16] if not flags & 15 else []}
    except (IndexError, ValueError, struct.error):
        return None


def dns_ptr(target, servers, timeout):
    if not servers:
        return {'available': False, 'status': 'skipped', 'hosts': [], 'target': target, 'reason': '未读取到 IPv4 DNS 解析器；未发送查询'}
    # Only OS-configured resolvers are passed by the registry. Never use model supplied servers.
    server, ident = servers[0], secrets.randbits(16)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as channel:
            channel.settimeout(timeout)
            channel.connect((server, 53))
            channel.send(ptr_query(target, ident))
            record = parse_ptr(channel.recv(4097), target, ident)
        if record is None: raise ValueError('Invalid DNS reply')
        return {'available': True, 'status': 'partial' if record['rcode'] not in (0, 3) else 'completed',
                'target': target, 'resolver': server, **record,
                'hosts': [{'ip': target, 'services': [], 'names': record['names'], 'method': 'dns_ptr'}] if record['names'] else [],
                'reason': 'DNS 反向名称线索；解析记录不能证明目标当前在线' if record['rcode'] in (0, 3) else '配置的解析器拒绝或未能完成反向查询'}
    except (OSError, ValueError):
        return {'available': True, 'status': 'partial', 'target': target, 'resolver': server, 'hosts': [], 'reason': 'DNS 反向查询未获有效答复；不据此判断目标不存在'}
