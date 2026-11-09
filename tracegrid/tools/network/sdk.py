"""Project-owned Go SDK workers. Only structured input; no user command lines."""
import json
import subprocess
import os
from ..binaries import ROOT, executable


def sdk_execute(name, scope, ports, timeout, target=None, template_ids=None, scheme=None):
    binary = executable('tracegrid-' + name + '-sdk')
    if not binary:
        return None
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
