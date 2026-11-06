from datetime import datetime, timezone
from ..domain.evidence_view import evidence_view


def now():
    return datetime.now(timezone.utc).isoformat()


def operation(run, title, output, stage="topology", change=None, assessment=None, evidence=None):
    index = len(run["operations"])
    item = {"id": f"{run['id']}-op-{index + 1}", "index": index, "stage": stage,
            "title": title, "output": output, "evidence": evidence or "",
            "completedAt": now(), "source": "Agent · 执行记录", "change": change or {}}
    if change and change.get("node"):
        item["nodeId"] = change["node"]["id"]
    if assessment:
        item["assessment"] = assessment
        item["nodeId"] = assessment["nodeId"]
    record = next((entry for entry in reversed(run['evidence']) if evidence and entry['id'] == evidence), None)
    if record:
        focus = (change or {}).get('node', {}).get('ip')
        item['result'] = evidence_view(record['method'], record['record'], focus=focus)
        if not any(fact['label'] == '检查目标' for fact in item['result']['facts']) and run.get('request', {}).get('scope'):
            item['result']['facts'].insert(1, {'label': '任务范围', 'value': run['request']['scope']})
        if record['method'] == 'diagnostic-command':
            item['output'] = item['result']['summary']
    run["operations"].append(item)
    return item


def evidence(run, method, record):
    ref = f"{run['id']}-evidence-{len(run['evidence']) + 1}"
    run["evidence"].append({"id": ref, "observedAt": now(), "method": method, "record": record})
    return ref


def node(address, name=None, services=None, open_ports=None):
    return {"id": "asset-" + address.replace(".", "-"), "ip": address, "name": name or address,
            "type": "主机", "x": 0, "y": 0, "risk": False, "honey": False,
            "services": services or [], "openPorts": open_ports or [],
            "source": "本机 Agent · 实际采集", "groupKey": "已观测资产"}
