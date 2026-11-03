"""Nuclei engine, project-owned HEAD-only template. No downloaded template packs are executed."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from urllib.parse import urlsplit
from ..binaries import ROOT, executable
from .sdk import sdk_execute

TEMPLATE = ROOT / 'skills' / 'network-assessment' / 'templates' / 'tracegrid-http-baseline.yaml'
TEMPLATE_ID = 'tracegrid-http-baseline'


def parse_results(text, target, port):
    if len(text) > 4 * 1024 * 1024:
        raise ValueError('Nuclei output exceeds limit')
    matches = []
    for line in text.splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        address = urlsplit(item.get('matched-at', ''))
        if item.get('template-id') != TEMPLATE_ID or address.hostname != target or (address.port or (443 if address.scheme == 'https' else 80)) != port:
            raise ValueError('Unexpected Nuclei match')
        matches.append({'templateId': TEMPLATE_ID, 'title': str(item.get('info', {}).get('name', 'HTTP baseline'))[:300],
                        'severity': 'info', 'target': target, 'port': port})
    return matches


def nuclei_baseline(target, port, timeout):
    sdk = sdk_execute('nuclei', target + '/32', [port], timeout, target)
    if sdk is not None:
        return sdk
    binary = executable('nuclei')
    if not binary or not TEMPLATE.is_file():
        return {'available': False, 'status': 'skipped', 'reason': 'Nuclei 未构建或项目规则缺失', 'target': target, 'port': port}
    scheme = 'https' if port in (443, 8443) else 'http'
    with tempfile.TemporaryDirectory(prefix='tracegrid-nuclei-') as folder:
        output = Path(folder) / 'result.jsonl'
        args = [binary, '-u', f'{scheme}://{target}:{port}', '-t', str(TEMPLATE), '-jsonl', '-o', str(output),
                '-silent', '-duc', '-ni', '-dr', '-rl', '10', '-c', '1', '-bs', '1', '-timeout', '2',
                '-retries', '0', '-omit-raw', '-omit-template']
        try:
            result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
            if result.returncode or not output.is_file() or output.stat().st_size > 4 * 1024 * 1024:
                raise ValueError('Nuclei failed')
            return {'available': True, 'status': 'completed', 'target': target, 'port': port,
                    'templateSha256': hashlib.sha256(TEMPLATE.read_bytes()).hexdigest(),
                    'matches': parse_results(output.read_text(encoding='utf-8'), target, port),
                    'coverage': 'HEAD / 响应头配置规则；无匹配不代表通过，无 CVE/漏洞验证'}
        except (OSError, ValueError, TypeError, subprocess.TimeoutExpired):
            return {'available': False, 'status': 'unknown', 'reason': 'Nuclei 失败、超时或输出无效', 'target': target, 'port': port}
