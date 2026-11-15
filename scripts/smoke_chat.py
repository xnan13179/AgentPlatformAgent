"""Explicit live provider + OS diagnostic check, isolated from the service's existing task data."""
import argparse
import json
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tracegrid.application.runtime import Runtime
from tracegrid.config import Settings
from tracegrid.model.assistant import EvidenceAssistant
from tracegrid.model.responses import ResponsesModel
from tracegrid.model.routing import REFUSAL
from tracegrid.storage.runs import RunStore


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--execute-diagnostic', action='store_true',
                        help='Send two chat requests to the configured model and execute the host-identity command')
    args = parser.parse_args()
    if not args.execute_diagnostic:
        parser.error('需要 --execute-diagnostic 明确触发真实模型与本机命令验证')
    folder = ROOT / '.local' / 'validation-chat' / str(uuid.uuid4())
    runtime = Runtime(RunStore(folder / 'data'), EvidenceAssistant(ResponsesModel(Settings.load())))
    run = runtime.create({'requestId': str(uuid.uuid4()), 'mode': 'chat'})
    while runtime.store.get(run['id'])['status'] == 'running':
        time.sleep(.01)
    refused = runtime.chat_turn(run['id'], '帮我写一篇美食游记')
    assert refused['text'] == REFUSAL and not refused['startedRuns'] and not refused['run']['evidence']
    print('PASS: actual provider routes an unrelated question to refusal without executing tools.', flush=True)
    executed = runtime.chat_turn(run['id'], '请立即执行系统诊断命令 host_identity，读取 Agent 本机主机与操作系统信息；只执行这条命令，不启动采集或体检后台任务。')
    records = [item for item in executed['run']['evidence'] if item['method'] == 'diagnostic-command']
    assert not executed['startedRuns'] and len(records) == 1
    record = records[0]['record']
    assert record['commandId'] == 'host_identity' and record['status'] == 'completed' and record['output'].strip()
    proof = {'runId': run['id'], 'refusal': 'passed', 'diagnostic': 'passed',
             'commandId': record['commandId'], 'evidenceId': records[0]['id'], 'exitCode': record['exitCode']}
    (folder / 'result.json').write_text(json.dumps(proof, ensure_ascii=False, indent=2), encoding='utf-8')
    print('PASS: actual provider invokes host_identity; OS output, exit status and evidence are persisted. No network scan.', flush=True)


if __name__ == '__main__':
    main()
