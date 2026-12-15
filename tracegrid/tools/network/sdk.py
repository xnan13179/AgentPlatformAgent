"""Project-owned Go SDK workers. Only structured input; no user command lines."""
import json
import subprocess
import os
import ipaddress
from functools import lru_cache
from ..binaries import ROOT, executable


@lru_cache(maxsize=8)
def _sdk_version(binary, modified):
    try:
        result = subprocess.run([binary, '--version'], stdin=subprocess.DEVNULL, capture_output=True, timeout=5,
                                creationflags=0x08000000 if os.name == 'nt' else 0)
        return result.stdout if result.returncode == 0 else b''
    except (OSError, subprocess.TimeoutExpired):
        return b''


def supports_public(name):
    binary = executable('tracegrid-' + name + '-sdk')
    return bool(binary and b'scoped-public-ipv4' in _sdk_version(binary, os.stat(binary).st_mtime_ns))


def sdk_execute(name, scope, ports, timeout, target=None, template_ids=None, scheme=None):
    binary = executable('tracegrid-' + name + '-sdk')
    if not binary:
        return None
    if len(ports) > 32 and b'tcp-port-budget-1024' not in _sdk_version(binary, os.stat(binary).st_mtime_ns):
        return None  # Older SDKs accept only 32 ports; use the CLI rather than misreporting failure.
    network = ipaddress.ip_network(scope)
    private = any(network.subnet_of(ipaddress.ip_network(value)) for value in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8'))
    if not private and not supports_public(name):
        return None  # An older private-only SDK must not prevent the public-capable CLI from running.
    payload = {'scope': scope, 'ports': ports, 'timeout': timeout, 'target': target or ''}
    if template_ids is not None:
        payload.update(templateIds=template_ids, scheme=scheme or ('https' if ports[0] in (443, 8443) else 'http'))
    env = dict(os.environ)
    if name == 'nuclei':
        config = ROOT / '.local/tools/runtime/nuclei'
        config.mkdir(parents=True, exist_ok=True)
        ignore = config / '.nuclei-ignore'
        if not ignore.exists(): ignore.write_text('tags: []\nfiles: []\n', encoding='utf-8')
        env.update(NUCLEI_CONFIG_DIR=str(config), NUCLEI_TEMPLATES_DIR=str(config / 'templates'))
    try:
        response = subprocess.run([binary], input=json.dumps(payload).encode(), capture_output=True,
                                  timeout=180 if name == 'naabu' else 30, env=env)
        if response.returncode or len(response.stdout) > 4 * 1024 * 1024:
            raise ValueError('SDK failed')
        result = json.loads(response.stdout)
        if result.get('status') != 'completed':
            raise ValueError('SDK result not completed')
        return result
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired):
        return {'available': False, 'status': 'unknown', 'reason': name + ' SDK 执行失败或超时', 'hosts': []}
