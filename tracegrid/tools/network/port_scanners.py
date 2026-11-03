"""Open-source scanner adapters with fixed arguments and project-scoped output files."""
import ipaddress
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
from ..binaries import executable
from .sdk import sdk_execute

LIMIT = 4 * 1024 * 1024


def parse_naabu(text, scope, ports):
    if len(text) > LIMIT:
        raise ValueError('Naabu output exceeds limit')
    hosts = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        address = str(ipaddress.ip_address(item['ip']))
        port = item['port']
        if ipaddress.ip_address(address) not in ipaddress.ip_network(scope) or type(port) is not int or port not in ports or item.get('protocol', 'tcp') != 'tcp':
            continue
        hosts.setdefault(address, set()).add(port)
    return [{'ip': address, 'services': [{'port': port, 'status': 'open'} for port in sorted(found)]}
            for address, found in hosts.items()]


def naabu_scan(scope, ports, timeout):
    sdk = sdk_execute('naabu', scope, ports, timeout)
    if sdk is not None:
        return sdk
    binary = executable('naabu')
    if not binary:
        return {'available': False, 'status': 'skipped', 'reason': 'Naabu 未构建或安装', 'hosts': []}
    with tempfile.TemporaryDirectory(prefix='tracegrid-naabu-') as folder:
        targets, output = Path(folder) / 'targets.txt', Path(folder) / 'result.jsonl'
        targets.write_text(scope + '\n', encoding='ascii')
        args = [binary, '-list', str(targets), '-p', ','.join(map(str, ports)), '-s', 'c', '-rate', '30',
                '-retries', '1', '-timeout', str(int(timeout * 1000)), '-json', '-silent', '-duc', '-o', str(output)]
        try:
            result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=180)
            if result.returncode or not output.is_file() or output.stat().st_size > LIMIT:
                raise ValueError('Naabu failed')
            return {'available': True, 'status': 'completed', 'profile': 'tcp-connect',
                    'hosts': parse_naabu(output.read_text(encoding='utf-8'), scope, ports)}
        except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
            return {'available': False, 'status': 'unknown', 'reason': 'Naabu 失败、超时或输出无效', 'hosts': []}


def zmap_ready():
    return platform.system() == 'Linux' and bool(executable('zmap'))


def zmap_scan(scope, ports):
    if not zmap_ready():
        return {'available': False, 'status': 'skipped', 'reason': 'ZMap 仅在 Linux 且已构建时执行，需要原始报文权限', 'hosts': []}
    # Do not widen a user scope to the default Internet target space. One explicit approved port per atom.
    network = ipaddress.ip_network(scope)
    if network.is_loopback:
        return {'available': False, 'status': 'skipped', 'reason': 'ZMap 不用于回环地址，使用 TCP Connect', 'hosts': []}
    with tempfile.TemporaryDirectory(prefix='tracegrid-zmap-') as folder:
        allow, block, output = (Path(folder) / name for name in ('allow.txt', 'block.txt', 'result.csv'))
        allow.write_text(str(network) + '\n', encoding='ascii')
        block.write_text('', encoding='ascii')
        args = [executable('zmap'), '-M', 'tcp_synscan', '-p', str(ports[0]), '-w', str(allow), '-b', str(block),
                '-r', '30', '-n', str(network.num_addresses), '-c', '2', '-f', 'saddr', '-O', 'csv', '-o', str(output)]
        try:
            result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
            if result.returncode or not output.is_file() or output.stat().st_size > LIMIT:
                raise ValueError('ZMap failed')
            addresses = set()
            for line in output.read_text(encoding='ascii').splitlines():
                if not line.strip() or line.strip() == 'saddr':
                    continue
                address = ipaddress.ip_address(line.strip())
                if address in network:
                    addresses.add(str(address))
            return {'available': True, 'status': 'completed', 'profile': 'bounded-tcp-syn', 'hosts': [
                {'ip': ip, 'services': [{'port': ports[0], 'status': 'open'}]} for ip in sorted(addresses)]}
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return {'available': False, 'status': 'unknown', 'reason': 'ZMap 失败、权限不足、超时或输出无效', 'hosts': []}
