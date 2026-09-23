"""Pure demo workflow. No network, shell, or external side effects."""
from copy import deepcopy
from datetime import datetime, timezone
from uuid import uuid4

TERMINAL = {"completed", "reused", "reported", "skipped"}


def iso(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()


def record(plan, kind, text, at, step_id=None):
    seq = len(plan["events"]) + 1
    event = {"id": f"{plan['id']}:{seq}", "sequence": seq, "type": kind, "at": iso(at), "text": text}
    if step_id:
        event["stepId"] = step_id
    plan["events"].append(event)


def validate_evidence(plan, step_id, evidence, at):
    if not isinstance(evidence, dict) or evidence.get("kind") != step_id:
        raise ValueError("结果类型必须与步骤一致")
    targets = evidence.get("targets")
    if not isinstance(targets, list) or len(targets) > 300 or any(not isinstance(t, str) for t in targets) or set(targets) != set(plan["scope"]):
        raise ValueError("结果范围必须与任务范围一致")
    try:
        if not isinstance(evidence.get("observedAt"), str):
            raise ValueError()
        time = datetime.fromisoformat(evidence["observedAt"].replace("Z", "+00:00"))
        if time.tzinfo is None:
            raise ValueError()
        age = at - time.timestamp()
        if age > 86400 or age < -300:
            raise ValueError()
    except (ValueError, TypeError, KeyError):
        raise ValueError("观测时间须带时区，且在过去 24 小时内") from None
    for key, limit in (("source", 200), ("summary", 4000)):
        value = evidence.get(key)
        if not isinstance(value, str) or not value.strip() or len(value) > limit or "请填写" in value:
            raise ValueError("请提供真实来源和摘要，不能保留模板文字")
    rows = evidence.get("records")
    if not isinstance(rows, list) or not 1 <= len(rows) <= 300:
        raise ValueError("需要 1–300 条结构化记录")
    covered = set()
    for row in rows:
        if not isinstance(row, dict) or row.get("target") not in plan["scope"]:
            raise ValueError("记录超出任务范围")
        covered.add(row["target"])
        if step_id == "services":
            ports = row.get("ports")
            if not isinstance(ports, list) or any(type(p) is not int or not 1 <= p <= 65535 for p in ports):
                raise ValueError("ports 必须是有效端口数组")
        else:
            value = row.get("name" if step_id == "discovery" else "result")
            if not isinstance(value, str) or not value.strip() or "请填写" in value:
                raise ValueError("记录缺少实际 name/result")
    if covered != set(plan["scope"]):
        raise ValueError("每个目标必须有对应记录")


def schedule(plan, at):
    steps = {s["id"]: s for s in plan["steps"]}
    for step in plan["steps"]:
        if step["status"] not in {"pending", "waiting_manual"}:
            continue
        if not all(steps[key]["status"] in TERMINAL for key in step["dependsOn"]):
            continue
        choice = step["choice"]
        if choice == "skip":
            step["status"] = "skipped"
            record(plan, "step.skipped", f"{step['title']}已跳过：{step['reason']}。不代表检查通过。", at, step["id"])
        elif choice in {"manual", "reuse"}:
            evidence = next((e for e in plan["evidence"] if e["id"] == step.get("evidenceId")), None)
            if evidence:
                try:
                    validate_evidence(plan, step["id"], evidence, at)
                except ValueError as exc:
                    step.pop("evidenceId", None)
                    record(plan, "evidence.rejected", str(exc), at, step["id"])
                    evidence = None
            if evidence:
                step["status"] = "reported" if choice == "manual" else "reused"
                record(plan, "step.reported", f"{step['title']}采用补充结果；来源未独立验证。", at, step["id"])
            else:
                if step["status"] != "waiting_manual":
                    record(plan, "step.waiting", f"{step['title']}等待结果；无依赖步骤继续执行。", at, step["id"])
                step["status"] = "waiting_manual"
        elif not any(s["status"] == "running" for s in plan["steps"]):
            step["status"] = "running"
            record(plan, "step.started", f"开始{step['title']} · 服务端演示执行器", at, step["id"])
    if all(s["status"] in TERMINAL for s in plan["steps"]):
        plan["status"] = "completed"
        record(plan, "run.completed", "任务结束，请核查跳过项和人工结果；未执行真实扫描。", at)
    elif not any(s["status"] == "running" for s in plan["steps"]):
        plan["status"] = "waiting_manual"


def start(plan, at):
    plan = deepcopy(plan)
    plan.update(version=1, status="running", startedAt=iso(at), events=[])
    for evidence in plan["evidence"]:
        validate_evidence(plan, evidence["kind"], evidence, at)
    record(plan, "run.created", f"服务端接收{plan['mode']}计划；{len(plan['scope'])} 个目标。关闭客户端不会取消任务。", at)
    for step in plan["steps"]:
        if step["choice"] != "agent":
            record(plan, "plan.choice", f"{step['title']}：{step['choice']}；{step['reason']}", at, step["id"])
    schedule(plan, at)
    return plan


def tick(plan, seconds, at):
    plan = deepcopy(plan)
    if plan["status"] != "running":
        return plan
    step = next((s for s in plan["steps"] if s["status"] == "running"), None)
    if step:
        previous = step["elapsed"]
        delta = min(max(seconds, 0), plan["duration"] / 6 - previous)
        step["elapsed"] += delta
        plan["elapsed"] += delta
        if int(step["elapsed"] / 5) > int(previous / 5):
            record(plan, "step.progress", f"{step['title']}：已处理 {int(step['elapsed'])} 秒", at, step["id"])
        if step["elapsed"] >= plan["duration"] / 6:
            step["status"] = "completed"
            record(plan, "step.completed", f"{step['title']}演示完成，未调用真实工具。", at, step["id"])
    schedule(plan, at)
    plan["version"] += 1
    return plan


def command(plan, body, at):
    plan = deepcopy(plan)
    action, status = body.action, plan["status"]
    if action == "pause" and status in {"running", "waiting_manual"}:
        plan["status"] = "paused"
    elif action == "resume" and status in {"paused", "waiting_manual"}:
        plan["status"] = "running"
        schedule(plan, at)
    elif action == "cancel" and status in {"running", "paused", "waiting_manual"}:
        plan["status"] = "cancelled"
    elif action in {"configure", "evidence"} and status in {"running", "paused", "waiting_manual"}:
        step = next((s for s in plan["steps"] if s["id"] == body.stepId), None)
        if not step or step["status"] not in {"pending", "waiting_manual"}:
            raise ValueError("只能修改尚未开始的步骤")
        if action == "configure":
            if status == "running":
                raise ValueError("请先暂停，再调整执行方式")
            if not body.choice or body.choice == "skip" and not body.reason.strip():
                raise ValueError("请选择执行方式；跳过需填写原因")
            step.update(choice=body.choice, reason=body.reason, status="pending")
            step.pop("evidenceId", None)
        else:
            if step["choice"] not in {"manual", "reuse"}:
                raise ValueError("当前步骤没有选择人工处理或复用结果")
            if len(plan["evidence"]) >= 60:
                raise ValueError("本任务已达到补充结果上限")
            validate_evidence(plan, step["id"], body.evidence, at)
            evidence = {key: body.evidence[key] for key in ("kind", "targets", "observedAt", "source", "summary", "records")}
            evidence.update(id=str(uuid4()), verified=False, origin="manual" if step["choice"] == "manual" else "imported")
            plan["evidence"].append(evidence)
            step["evidenceId"] = evidence["id"]
            if status == "waiting_manual":
                plan["status"] = "running"
                schedule(plan, at)
    else:
        raise ValueError("当前任务状态不支持此操作")
    record(plan, "command." + action, f"收到操作：{action}" + (f" · {body.stepId} · {body.reason}" if body.stepId else ""), at, body.stepId)
    plan["version"] += 1
    return plan
