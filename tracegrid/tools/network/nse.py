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
    'nmap_smb_audit': ({139, 445}, ('smb-protocols', 'smb2-security-mode', 'smb-security-mode', 'smb2-capabilities')),
    'nmap_ssh_audit': ({22}, ('ssh2-enum-algos', 'ssh-hostkey')),
    'nmap_tls_audit': ({443, 465, 636, 853, 993, 995, 2376, 6380, 8443, 9443, 10443}, ('ssl-enum-ciphers', 'ssl-cert')),
    'nmap_database_audit': ({3306, 6379}, ('mysql-info', 'redis-info')),
    'nmap_rdp_audit': ({3389}, ('rdp-enum-encryption', 'rdp-ntlm-info')),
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


def nse_audit(profile, target, port, depth='light', hostname=None):
    if depth not in ('light', 'deep'):
        raise ValueError('NSE 检查程度无效')
    ports, scripts = PROFILES[profile]
    ipaddress.IPv4Address(target)
    if type(port) is not int or not 1 <= port <= 65535 or port not in ports and profile not in ('nmap_tls_audit', 'nmap_ssh_audit'):
        raise ValueError('NSE 端口不在该检查清单中')
    if profile == 'nmap_database_audit':
        scripts = ('mysql-info',) if port == 3306 else ('redis-info',)
    if hostname is not None:
        try:
            hostname = hostname.encode('idna').decode('ascii').lower().rstrip('.')
        except (AttributeError, UnicodeError):
            raise ValueError('NSE 目标域名无效') from None
        if len(hostname) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in hostname.split('.')):
            raise ValueError('NSE 目标域名无效')
    binary = executable('nmap')
    base = {'target': target, 'port': port, 'selectedScripts': list(scripts), 'profile': profile,
            'inspectionProfile': 'standard', 'versionIntensity': 7,
            **({'serverName': hostname} if hostname else {}),
            'coverage': '固定脚本的协议、配置或漏洞检测结果；不执行漏洞利用，未命中不代表不存在其他漏洞。'}
    if not binary:
        return {**base, 'available': False, 'status': 'skipped', 'reason': '未安装或打包 Nmap，已跳过深入检查'}
    with tempfile.TemporaryDirectory(prefix='tracegrid-nse-') as folder:
        output = Path(folder) / 'result.xml'
        # The TLS profile is explicitly selected for this approved endpoint. Force only its two
        # registered scripts on nonstandard ports where Nmap may not yet identify the protocol.
        prefix = '+' if profile in ('nmap_tls_audit', 'nmap_ssh_audit') and port not in ports else ''
        selected = [prefix + script for script in scripts]
        args = [binary, '-n', '--unprivileged', '-sT', '-Pn', '-sV']
        args += ['--version-intensity', '7']
        args += ['--max-retries', '1', '--max-rate', '32', '--script-timeout', '45s',
                 '--host-timeout', '120s',
                 '-p', str(port), '--script', ','.join(selected), '-oX', str(output), target]
        if profile in ('nmap_smb_audit', 'nmap_smb_vuln', 'nmap_smb_identity'):
            args[1:1] = ['--script-args', 'smbport=' + str(port)]
        if profile == 'nmap_tls_audit' and hostname:
            args[1:1] = ['--script-args', 'tls.servername=' + hostname]
        for directory in (Path(binary).parent.parent / 'share/nmap', Path(binary).parent):
            if (directory / 'nmap-services').is_file():
                args[1:1] = ['--datadir', str(directory)]
                break
        try:
            result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=135,
                                    creationflags=0x08000000 if os.name == 'nt' else 0)
            if result.returncode or not output.is_file() or output.stat().st_size > 4 * 1024 * 1024:
                raise ValueError('NSE 执行不完整')
            records = parse_scripts(output.read_text(encoding='utf-8'), target, port, scripts)
            usable = {item['id'] for item in records if item.get('output', '').strip()
                      and not re.search(r'(?im)^\s*(?:error|failed|timed\s*out|timeout)\b', item['output'])}
            missing = [script for script in scripts if script not in usable]
            hosts = []
            if profile == 'nmap_smb_identity':
                text = '\n'.join(item['output'] for item in records)
                attrs = {}
                for label, key in [('OS', 'os'), ('Computer name', 'computerName'), ('Domain name', 'domain')]:
                    match = re.search(r'(?im)^\s*' + label + r':\s*([^\r\n]+)', text)
                    if match: attrs[key] = match.group(1)[:300]
                if attrs: hosts = [{'ip': target, 'services': [], 'identity': {'protocol': 'smb', **attrs}}]
            return {**base, 'hosts': hosts, 'available': True, 'status': 'partial' if missing else 'completed',
                    'scripts': records, 'missingScripts': missing,
                    'reason': f'执行 {len(scripts)} 个已登记脚本，{len(usable)} 个取得有效输出。'
                              + ('未取得有效输出：' + '、'.join(missing) + '；未计为检查完成或通过。' if missing else '所选脚本均返回记录，具体判定依据实际输出。')}
        except (OSError, ValueError, ET.ParseError, subprocess.TimeoutExpired):
            return {**base, 'available': False, 'status': 'unknown', 'reason': 'NSE 未完整返回：工具、脚本库、权限、超时或协议不适用；后续操作继续'}
