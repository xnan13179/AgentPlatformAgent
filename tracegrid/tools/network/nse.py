"""Audited NSE profiles. No arbitrary scripts, shell flags, credentials or target expansion."""
import ipaddress
import re
import os
import subprocess
import tempfile
from pathlib import Path
from xml.etree import ElementTree as ET
from ..binaries import executable

PROFILES = {
    'nmap_smb_identity': ({139, 445}, ('smb-os-discovery',)),
    'nmap_smb_audit': ({139, 445}, ('smb-protocols', 'smb2-security-mode')),
    'nmap_ssh_audit': ({22}, ('ssh2-enum-algos', 'ssh-hostkey')),
    'nmap_tls_audit': ({443, 465, 636, 853, 993, 995, 8443}, ('ssl-enum-ciphers', 'ssl-cert')),
    'nmap_database_audit': ({3306, 6379}, ('mysql-info', 'redis-info')),
    'nmap_rdp_audit': ({3389}, ('rdp-enum-encryption',)),
    'nmap_smb_vuln': ({445}, ('smb-vuln-ms17-010',)),
}


def parse_scripts(data, target, port, allowed):
    if len(data) > 4 * 1024 * 1024 or '<!ENTITY' in data.upper():
        raise ValueError('NSE XML 超过限制或包含实体声明')
    root = ET.fromstring(data)
    if root.tag != 'nmaprun':
        raise ValueError('NSE XML 根节点无效')
    scripts = []
    for host in root.findall('host'):
        address = host.find("address[@addrtype='ipv4']")
        if address is None or address.get('addr') != target:
            continue
        elements = host.findall('./hostscript/script')
        elements += host.findall(f'./ports/port[@protocol="tcp"][@portid="{port}"]/script')
        for script in elements:
            if script.get('id') not in allowed:
                raise ValueError('NSE 返回未选择的脚本')
            fields = {item.get('key'): (item.text or '')[:2000] for item in script.findall('elem') if item.get('key')}
            scripts.append({'id': script.get('id'), 'output': script.get('output', '')[:18000], **({'fields': fields} if fields else {})})
    return scripts


def nse_audit(profile, target, port):
    ports, scripts = PROFILES[profile]
    ipaddress.IPv4Address(target)
    if port not in ports:
        raise ValueError('NSE 端口不在该检查清单中')
    binary = executable('nmap')
    base = {'target': target, 'port': port, 'selectedScripts': list(scripts), 'profile': profile,
            'coverage': '固定脚本的协议、配置或漏洞检测结果；不执行漏洞利用，未命中不代表不存在其他漏洞。'}
    if not binary:
        return {**base, 'available': False, 'status': 'skipped', 'reason': '未安装或打包 Nmap，已跳过深入检查'}
    with tempfile.TemporaryDirectory(prefix='tracegrid-nse-') as folder:
        output = Path(folder) / 'result.xml'
        args = [binary, '-n', '--unprivileged', '-sT', '-Pn', '-sV', '--version-light',
                '--max-retries', '1', '--max-rate', '32', '--script-timeout', '20s', '--host-timeout', '60s',
                '-p', str(port), '--script', ','.join(scripts), '-oX', str(output), target]
        if profile in ('nmap_smb_audit', 'nmap_smb_vuln', 'nmap_smb_identity'):
            args[1:1] = ['--script-args', 'smbport=' + str(port)]
        for directory in (Path(binary).parent.parent / 'share/nmap', Path(binary).parent):
            if (directory / 'nmap-services').is_file():
                args[1:1] = ['--datadir', str(directory)]
                break
        try:
            result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=75,
                                    creationflags=0x08000000 if os.name == 'nt' else 0)
            if result.returncode or not output.is_file() or output.stat().st_size > 4 * 1024 * 1024:
                raise ValueError('NSE 执行不完整')
            records = parse_scripts(output.read_text(encoding='utf-8'), target, port, scripts)
            hosts = []
            if profile == 'nmap_smb_identity':
                text = '\n'.join(item['output'] for item in records)
                attrs = {}
                for label, key in [('OS', 'os'), ('Computer name', 'computerName'), ('Domain name', 'domain')]:
                    match = re.search(r'(?im)^\s*' + label + r':\s*([^\r\n]+)', text)
                    if match: attrs[key] = match.group(1)[:300]
                if attrs: hosts = [{'ip': target, 'services': [], 'identity': {'protocol': 'smb', **attrs}}]
            return {**base, 'hosts': hosts, 'available': True, 'status': 'completed', 'scripts': records,
                    'reason': f'执行 {len(scripts)} 个已登记脚本，取得 {len(records)} 条脚本输出；未返回项目不计为通过。'}
        except (OSError, ValueError, ET.ParseError, subprocess.TimeoutExpired):
            return {**base, 'available': False, 'status': 'unknown', 'reason': 'NSE 未完整返回：工具、脚本库、权限、超时或协议不适用；后续操作继续'}
