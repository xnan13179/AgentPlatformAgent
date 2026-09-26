"""Explicit manual model check. Sends synthetic documentation-range data only."""
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import httpx
from honeyagent.configuration import load_local_settings
from honeyagent.model_analysis import analyze_model


def main():
    load_local_settings()
    body = {'batchId': str(uuid4()), 'source': '连接测试：合成样例，不是真实内网资产',
            'observedAt': datetime.now(timezone.utc).isoformat(),
            'assets': [{'id': 'connection-check', 'ip': '192.0.2.1', 'name': '合成联调资产', 'ports': []}], 'links': []}
    started, fragments = time.monotonic(), []
    def emit(text):
        fragments.append(text)
        print(json.dumps({'event': 'analysis.delta', 'characters': len(text)}, ensure_ascii=True), flush=True)
    try:
        result = analyze_model(body, emit)
        report = {'status': 'passed', 'fragments': len(fragments), 'characters': len(result),
                  'citationValidated': True, 'elapsedSeconds': round(time.monotonic() - started, 2)}
    except httpx.HTTPStatusError as error:
        report = {'status': 'failed', 'httpStatus': error.response.status_code, 'fragments': len(fragments)}
    except Exception as error:
        known = {'模型输出超过时间或大小限制', '模型事件流未完整结束', '不支持的模型输出',
                 '模型输出过长', '模型输出被截断或未正常结束', '模型输出不完整或引用无效', '服务端模型未配置'}
        # Only our own fixed validation messages may be exposed, never provider text.
        reason = str(error) if type(error) is ValueError and str(error) in known else 'network or configuration error'
        report = {'status': 'failed', 'reason': reason, 'fragments': len(fragments)}
    report['elapsedSeconds'] = round(time.monotonic() - started, 2)
    directory = Path(__file__).resolve().parent.parent / '.local'
    directory.mkdir(exist_ok=True)
    (directory / 'model-check.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps(report), flush=True)
    return 0 if report['status'] == 'passed' else 1


if __name__ == '__main__':
    sys.exit(main())
