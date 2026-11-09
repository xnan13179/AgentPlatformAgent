import threading
import uuid
from ..domain.scope import validate_request, targets
from ..domain.assessment import assess
from ..domain.run_state import retryable
from ..tools.inventory import local_inventory
from ..tools.tcp import check_target
from ..tools.host_health import host_health
from ..domain.health import judge, health_assessment
from .network_workflow import NetworkWorkflow
from .host_workflow import HostWorkflow
from .failures import failure_details
from .operations import evidence, node, now, operation
from .chat_actions import ChatActions
from .network_projection import inventory as observed_inventory

TERMINAL = {"completed", "partial", "cancelled", "failed"}


class Runtime:
    def __init__(self, store, assistant, inventory=local_inventory, tcp=check_target, health=host_health, network_tools=None):
        self.store, self.assistant = store, assistant
        self.inventory, self.tcp = inventory, tcp
        self.health = health
        self.network = NetworkWorkflow(store, assistant, self._active, network_tools)
        self.host = HostWorkflow(store, assistant, self._active)
        self.lock = threading.RLock()
        self.workers = {}
        self.chat_lock = threading.Lock()

    def create(self, raw):
        request = validate_request(raw)
        with self.lock:
            if request['mode'] != 'chat' and any(run["status"] == "running" and run["request"]["requestId"] != request["requestId"]
                   for run in self.store.runs.values()):
                raise ValueError("已有采集任务运行，请先暂停或等待结束")
            run = {"id": str(uuid.uuid4()), "revision": 1, "status": "running", "phase": "planning", "createdAt": now(),
                   "request": request, "operations": [], "evidence": [], "processed": 0,
                   "total": 0 if request["mode"] == "chat" else 1 if request["mode"] == "local" else len(targets(request["scope"])),
                   "analysisDone": False, "summary": "", "error": ""}
            if request['mode'] in ('network', 'local'):
                run['requireModelDecision'] = True
                run['agentLoop'] = request['mode'] == 'local'
            result, created = self.store.create(run)
            if created:
                self._launch(result["id"])
            return result

    def _launch(self, run_id):
        existing = self.workers.get(run_id)
        if existing and existing.is_alive():
            return
        worker = threading.Thread(target=self._execute, args=(run_id,), daemon=True)
        self.workers[run_id] = worker
        worker.start()

    def command(self, run_id, action):
        with self.lock:
            run = self.store.get(run_id)
            if action not in ("pause", "resume", "cancel"):
                raise ValueError("未知任务指令")
            failed_network_retry = action == "resume" and retryable(run)
            if run["status"] in TERMINAL and not failed_network_retry:
                raise ValueError("任务已经结束，请创建新任务")
            if action == "resume":
                if any(other["id"] != run_id and other["status"] == "running" for other in self.store.runs.values()):
                    raise ValueError("已有其他任务运行")
                def resume(value):
                    if failed_network_retry:
                        value.setdefault('failureHistory', []).append({
                            'retriedAt': now(), 'error': value.get('error', ''),
                            'failure': value.get('failure', {}), 'processed': value['processed']})
                        operation(value, '继续未完成检查', '保留已有证据与完成步骤，从未完成的采集单元继续；不会重跑已完成扫描。')
                    value.update(status="running", error="")
                result = self.store.update(run_id, resume)
                self._launch(run_id)
                return result
            return self.store.update(run_id, lambda value: value.update(
                status="paused" if action == "pause" else "cancelled",
                summary=value["summary"] if action == "pause" else "任务已取消，已采集证据保留"))

    def _active(self, run_id):
        return self.store.get(run_id)["status"] == "running"

    def _execute(self, run_id):
        crashed = False
        try:
            run = self.store.get(run_id)
            request = run["request"]
            if request['mode'] == 'chat':
                self.store.update(run_id, lambda value: value.update(status='completed', summary='智能体已就绪。可以直接要求发现指定内网资源、执行本机诊断或安全体检；实际采集将作为独立任务展示。'))
                return
            if request["mode"] == "network":
                if not self.network.execute(run_id):
                    return
            elif request['mode'] == 'local' and run.get('agentLoop'):
                if not self.host.execute(run_id):
                    return
            elif request["mode"] == "local":
                if not run["processed"] and self._active(run_id):
                    record = self.inventory(request["scope"])
                    def save(value):
                        ref = evidence(value, "local-os-inventory", record)
                        operation(value, "读取本机网络信息", "；".join(record["notes"]) or "已读取本机地址；未主动扫描其他主机", evidence=ref)
                        for address in record["addresses"]:
                            operation(value, "登记本机资产 " + address, record["os"],
                                      change={"node": node(address, record["hostname"])}, evidence=ref)
                        value["processed"] = 1
                    self.store.update(run_id, save)
            else:
                for address in targets(request["scope"])[run["processed"]:]:
                    if not self._active(run_id):
                        return
                    record = self.tcp(address, request["ports"], request["timeout"])
                    def save(value):
                        ref = evidence(value, "tcp-connect", record)
                        open_ports = [item["port"] for item in record["ports"] if item["status"] == "open"]
                        # Connection refused also establishes a responding host; timeout does not.
                        observed = any(item["status"] in ("open", "closed") for item in record["ports"])
                        change = {"node": node(address, services=[f"TCP/{port}" for port in open_ports], open_ports=open_ports)} if observed else {}
                        operation(value, "TCP 检查 " + address,
                                  "; ".join(f"{item['port']}: {item['status']}" for item in record["ports"]),
                                  change=change, evidence=ref)
                        value["processed"] += 1
                    self.store.update(run_id, save)
            if not self._active(run_id):
                return
            run = self.store.get(run_id)
            if request['mode'] == 'local' and not run.get('healthDone'):
                records = self.health(request.get('extended', False))
                def save_health(value):
                    checks = []
                    for record in records:
                        ref = evidence(value, 'host-health-tool', record)
                        check = {**judge(record), 'evidence': ref}
                        checks.append(check)
                        operation(value, check['title'] + ' · ' + check['status'], check['detail'] + ' · ' + check['recommendation'], 'health', evidence=ref)
                    assets = [item['change']['node'] for item in value['operations'] if item['change'].get('node')]
                    if assets:
                        assessment = health_assessment(assets[0], checks)
                        if assessment['findings']:
                            operation(value, '更新资产复核状态', '存在需要人工确认的体检项；这不表示已验证漏洞。',
                                      'health', change={'patch': {'id': assets[0]['id'], 'risk': True}})
                        operation(value, '本机安全体检汇总', assessment['summary'], 'health', assessment=assessment)
                    value['healthDone'] = True
                self.store.update(run_id, save_health)
                run = self.store.get(run_id)
            if not run["analysisDone"]:
                def analyze(value):
                    for op in list(value["operations"]):
                        asset = op["change"].get("node")
                        if asset and request['mode'] != 'local':
                            assessment = assess(asset, op["evidence"], request["mode"])
                            operation(value, "暴露面体检 · " + asset["ip"], assessment["summary"], "health",
                                      change={"patch": {"id": asset["id"], "risk": bool(assessment["findings"])}},
                                      assessment=assessment, evidence=op["evidence"])
                    operation(value, "检查覆盖范围", "未执行服务指纹、漏洞验证、补丁、账号及配置基线检查；无连接证据时不生成拓扑连线。", "health")
                    value["analysisDone"] = True
                self.store.update(run_id, analyze)
            if not self._active(run_id):
                return
            run = self.store.get(run_id)
            assets = [asset for asset in observed_inventory(run).values() if asset.get('type') != '采集器' and asset.get('ip') != 'Agent']
            responded = sum(asset.get('observationState') == 'responded' for asset in assets)
            candidates = sum(asset.get('observationState') == 'candidate' for asset in assets)
            observed = len(assets) - responded - candidates
            summary = f"完成 {run['processed']}/{run['total']} 项操作，记录 {responded} 个响应资源、{candidates} 个未证实在线的地址记录、{observed} 个其他观测资源。检查覆盖情况已记录；未执行漏洞利用。"
            if candidates:
                clues = [asset for asset in assets if asset.get('observationState') == 'candidate']
                no_response = sum(asset.get('verification', {}).get('state') == 'no_response' for asset in clues)
                limited = sum(asset.get('verification', {}).get('state') == 'limited' for asset in clues)
                summary += f"地址复核：{no_response} 个已探测未响应、{limited} 个探测受限、{candidates - no_response - limited} 个缺少探测记录。缓存和名称记录不能证明设备本次在线；未响应也不能判定设备离线或不存在。"
            skipped = sum(state.get('status') == 'skipped' for state in run.get('stepResults', {}).values())
            if skipped:
                summary += f"其中 {skipped} 项因无适用目标或工具不支持而跳过，未计为检查通过。"
            partial = run.get('verificationIncomplete', False) or any(state.get("status") == "partial" or state.get('status') == 'skipped' and state.get('units') for state in run.get("stepResults", {}).values()) or any(any(item["status"] in ("timeout", "error") for item in event["record"].get("ports", []))
                          or event["record"].get("notes") for event in run["evidence"])
            if request["analyze"] and not run.get("aiSummary"):
                try:
                    self.store.update(run_id, lambda value: value.update(phase='analysis'))
                    analysis_snapshot = {**run, 'status': 'partial' if partial else 'completed', 'collectionComplete': True}
                    text = self.assistant.answer(analysis_snapshot, "采集阶段已经结束。总结本次资产采集与暴露面体检，引用证据，明确未检查项，给出下一步建议；区分采集完成与探测超时造成的部分结果。")
                    summary += "\n\nAI 分析（解释性结论）：\n" + text
                    def save_ai(value):
                        item = operation(value, "AI 证据解读", text, "health", evidence="AI-" + run_id)
                        item["source"] = "模型中转站 · AI 证据解读，非验证结果"
                        value["aiSummary"] = text
                    self.store.update(run_id, save_ai)
                except Exception:
                    partial = True
                    summary += "\nAI 分析未完成，请检查中转站连接与额度；实际采集和规则结果已保留。"
            elif run.get("aiSummary"):
                summary += "\n\nAI 分析（解释性结论）：\n" + run["aiSummary"]
            def finish(value):
                if value["status"] == "running":
                    value.update(status="partial" if partial else "completed", phase='finished', summary=summary)
            self.store.update(run_id, finish)
        except Exception as error:
            crashed = True
            def fail(value):
                if value["status"] not in TERMINAL:
                    progress = value.get('progress') or {}
                    label = progress.get('label', '')
                    error_type = type(error).__name__
                    details = failure_details(value, error)
                    value.update(status="failed", phase='finished', error=(
                        f"{label or 'Agent 执行'}阶段中断（{error_type}）；已采集证据保留，可重试失败步骤。"
                        if label else f"Agent 执行中断（{error_type}）；已采集证据保留，可重试失败步骤。"),
                        failure=details)
            self.store.update(run_id, fail)
        finally:
            with self.lock:
                self.workers.pop(run_id, None)
                # A resume may arrive while the old worker is still returning.
                if not crashed and self.store.get(run_id)["status"] == "running":
                    self._launch(run_id)

    def chat(self, run_id, question):
        return self.chat_turn(run_id, question)['text']

    def chat_turn(self, run_id, question, context=''):
        if not isinstance(question, str) or not question.strip() or len(question) > 4000:
            raise ValueError("请输入 1–4000 字的提问")
        if not isinstance(context, str) or len(context) > 1000:
            raise ValueError('界面上下文长度无效')
        if not self.chat_lock.acquire(blocking=False):
            raise ValueError("已有 AI 回答生成中，请稍后")
        try:
            run = self.store.get(run_id)
            history = run.get('conversation', [])
            actions = ChatActions(self, run_id, question)
            actions.context = context
            try:
                answer = (self.assistant.chat(run, question, history, actions) if hasattr(self.assistant, 'chat')
                          else self.assistant.answer(run, question, history))
            except Exception:
                if not actions.started_ids and not actions.cache:
                    raise
                # Model failure must not hide a dispatched task or repeat its commands on retry.
                answer = '工具操作已记录，但模型总结未完成。请在执行时序查看原始证据。'
                if actions.started_ids:
                    answer += '\n后台任务已启动：' + '、'.join(actions.started_ids) + '；请在任务列表查看进度与结果。'
            self.store.update(run_id, lambda value: value.update(conversation=(
                value.get('conversation', []) + [{'role': 'user', 'content': question[:4000]},
                                                  {'role': 'assistant', 'content': answer[:20000]}])[-40:]))
            return {'text': answer, 'run': self.store.get(run_id),
                    'startedRuns': [self.store.get(ident) for ident in actions.started_ids]}
        finally:
            self.chat_lock.release()
