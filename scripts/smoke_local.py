"""Explicit live integration: only 127.0.0.1 and this service's own listening port."""
import argparse
import json
import sys
import time
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tracegrid.config import Settings


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--ai', action='store_true', help='Send local task evidence to the configured model provider')
    args = parser.parse_args()
    settings = Settings.load()

    def request(path, body=None):
        message = urllib.request.Request(f'http://127.0.0.1:{settings.port}/v1' + path,
            data=None if body is None else json.dumps(body).encode(),
            headers={'Authorization': 'Bearer ' + settings.token, 'Content-Type': 'application/json'})
        with urllib.request.urlopen(message, timeout=120) as response:
            return json.loads(response.read())

    proof = {'status': request('/status')['version'], 'checks': []}
    for mode in ('local', 'tcp'):
        run = request('/runs', {'requestId': str(uuid.uuid4()), 'scope': '127.0.0.1',
            'mode': mode, 'ports': [settings.port], 'approved': True, 'analyze': args.ai and mode == 'local'})
        deadline = time.monotonic() + 120
        while run['status'] in ('running', 'paused') and time.monotonic() < deadline:
            time.sleep(.2)
            run = request('/runs/' + run['id'])
        assert run['status'] == 'completed', run.get('error') or run.get('summary')
        assert any(op['change'].get('node', {}).get('ip') == '127.0.0.1' for op in run['operations'])
        assert all(not op['change'].get('link') and not op.get('investigation') for op in run['operations'])
        if mode == 'tcp':
            assert run['evidence'][0]['record']['ports'][0]['status'] == 'open'
        if args.ai and mode == 'local':
            assert any(op['title'] == 'AI 证据解读' for op in run['operations'])
            answer = request('/runs/' + run['id'] + '/chat', {'question': '用一句话说明本任务检查的局限。'})
            assert answer['text'].strip()
        proof['checks'].append({'mode': mode, 'runId': run['id'], 'operations': len(run['operations']),
                                'evidence': len(run['evidence']), 'ai': args.ai and mode == 'local', 'result': 'passed'})
    (ROOT / '.local' / 'live-validation.json').write_text(json.dumps(proof, indent=2), encoding='utf-8')
    print('PASS: actual OS loopback inventory and TCP connect to this local service; no private subnet probes or deployments.')
    if args.ai:
        print('PASS: actual configured provider analysis and evidence chat.')


if __name__ == '__main__':
    main()
