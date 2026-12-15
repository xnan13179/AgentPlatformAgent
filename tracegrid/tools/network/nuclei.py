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


def nuclei_checks(target, port, timeout, template_ids, scheme=None):
    from .template_catalog import selected, template_path
    entries = selected(template_ids)
    scheme = scheme or ('https' if port in (443, 8443) else 'http')
    if scheme not in ('http', 'https'):
        raise ValueError('Invalid service scheme')
    base = {'target': target, 'port': port, 'selectedTemplates': entries,
            'coverage': '仅检查选定端点和明确路径；未命中不表示其他路径或整个资产没有问题。'}
    hashes = {entry['id']: hashlib.sha256(template_path(entry).read_bytes()).hexdigest() for entry in entries}
    sdk = sdk_execute('nuclei', target + '/32', [port], timeout, target, template_ids, scheme)
    if sdk and sdk.get('available') and sdk.get('selectedTemplates') == template_ids and all(sdk.get('templateHashes', {}).get(key) == value for key, value in hashes.items()):
        matches = sdk.get('matches', [])
    else:
        # Extra (curated CVE) templates are not embedded in the Go SDK; the CLI is the
        # only executor for them until the SDK is rebuilt with the pack included.
        binary = executable('nuclei')
        if not binary:
            return {**base, 'available': False, 'status': 'skipped',
                    'reason': '需要重建 Nuclei SDK 或安装 Nuclei CLI，当前未执行专项检查'}
        with tempfile.TemporaryDirectory(prefix='tracegrid-issues-') as folder:
            output = Path(folder) / 'result.jsonl'
            args = [binary, '-u', f'{scheme}://{target}:{port}', '-rsr', '65536',
                    '-t', ','.join(str(template_path(entry)) for entry in entries),
                    '-jsonl', '-o', str(output), '-silent', '-duc', '-ni', '-dr', '-rl', '10', '-c', '1', '-bs', '1',
                    '-timeout', '2', '-retries', '0', '-omit-raw', '-omit-template']
            try:
                response = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
                                          creationflags=0x08000000 if __import__('os').name == 'nt' else 0)
                if response.returncode or not output.is_file() or output.stat().st_size > 4 * 1024 * 1024:
                    raise ValueError('Incomplete template execution')
                matches = [{'templateId': row.get('template-id'), 'matchedAt': row.get('matched-at')} for line in output.read_text(encoding='utf-8').splitlines() if line.strip() for row in [json.loads(line)]]
            except (OSError, ValueError, subprocess.TimeoutExpired):
                return {**base, 'available': False, 'status': 'unknown', 'reason': '专项模板执行失败或未完整返回；保留其他结果'}
    indexed = {entry['id']: entry for entry in entries}
    normalized = []
    for match in matches:
        entry = indexed.get(match.get('templateId'))
        url = urlsplit(match.get('matchedAt', ''))
        location = url.path + ('?' + url.query if url.query else '')
        expected = [path.replace('{{BaseURL}}', '') for path in entry['paths']] if entry else []
        if not entry or url.hostname != target or (url.port or (443 if url.scheme == 'https' else 80)) != port or location not in expected:
            raise ValueError('Unexpected template endpoint or match')
        normalized.append({**entry, 'templateId': entry['id'], 'matchedAt': match['matchedAt'],
                           'templateSha256': hashes[entry['id']]})
    return {**base, 'available': True, 'status': 'completed', 'matches': normalized,
            'reason': f'执行 {len(entries)} 项专项规则，命中 {len(normalized)} 项；未保存响应正文或敏感属性值。'}
