import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from tracegrid.application.runtime import Runtime
from tracegrid.domain.scope import validate_request
from tracegrid.storage.runs import RunStore
from tracegrid.model.assistant import EvidenceAssistant
from types import SimpleNamespace
from tracegrid.domain.host_plan import validate_host_plan


class FakeAssistant:
    def plan(self, request, capabilities):
        return validate_host_plan({'summary': 'synthetic audit', 'steps': [
            {'id': 'host' + str(i), 'tool': tool, 'dependsOn': [], 'reason': 'synthetic model goal'}
            for i, tool in enumerate(('local_inventory', 'firewall-profiles', 'defender-state', 'host_review'))]})
    def decide(self, run, candidates, *_):
        return {'stepId': candidates[0]['id'], 'reason': 'synthetic model selects one observation'}
    def answer(self, _run, _question, _history=None):
        return "仅依据已记录证据解释，未执行漏洞验证。"


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = RunStore(Path(self.temp.name))
        self.record = {"hostname": "fixture-host", "os": "fixture-os", "addresses": ["127.0.0.1"], "notes": []}
        self.runtime = Runtime(self.store, FakeAssistant(), inventory=lambda _: self.record, health=lambda *_: [
            {'check': 'firewall-profiles', 'available': True, 'raw': [{'Name': 'Public', 'Enabled': 'True'}]},
            {'check': 'defender-state', 'available': False, 'reason': 'fixture unavailable'}])
        self.runtime.host.tools = SimpleNamespace(capabilities=lambda: [], execute=lambda tool, request:
            self.runtime.inventory(request['scope']) if tool == 'local_inventory' else next(record for record in self.runtime.health() if record['check'] == tool))

    def request(self, **kwargs):
        return {"requestId": "fixture-1", "scope": "127.0.0.1", "mode": "local", **kwargs}

    def finished(self, run_id):
        for _ in range(200):
            run = self.store.get(run_id)
            if run["status"] in ("completed", "partial", "failed", "cancelled"):
                worker = self.runtime.workers.get(run_id)
                if worker:
                    worker.join(2)
                    self.assertFalse(worker.is_alive(), 'wait for the worker before removing its temporary evidence directory')
                return run
            time.sleep(.01)
        self.fail("task did not finish")

    def test_scope_and_explicit_scan_authorization(self):
        for change in ({"scope": "8.8.8.8"}, {"scope": "10.0.0.0/8"}, {"mode": "tcp"},
                       {"ports": [True]}, {"ports": [0]}, {"timeout": float('nan')}):
            with self.assertRaises(ValueError):
                validate_request(self.request(**change))

    def test_local_collection_has_no_fabricated_edges_or_vulnerabilities(self):
        run = self.finished(self.runtime.create(self.request(analyze=True))["id"])
        self.assertEqual(run["status"], "completed")
        self.assertEqual(len(run["evidence"]), 4)
        self.assertFalse(any(op["change"].get("link") for op in run["operations"]))
        self.assertFalse(any(op.get("investigation") or op.get("deployment") for op in run["operations"]))
        self.assertIn("AI 分析", run["summary"])
        assessment = next(op['assessment'] for op in run['operations'] if op.get('assessment'))
        self.assertEqual(assessment['coverage'], 'host-baseline')
        self.assertEqual([item['status'] for item in assessment['checks']], ['pass', 'unknown'])
        restored = RunStore(self.temp.name).get(run["id"])
        self.assertEqual(restored["evidence"], run["evidence"])

    def test_tcp_timeout_is_not_a_discovered_asset_and_open_port_is_not_verified(self):
        self.runtime.tcp = lambda target, ports, timeout: {"target": target, "ports": [
            {"port": 445, "status": "open" if target.endswith('.1') else "timeout"}]}
        run = self.finished(self.runtime.create(self.request(mode="tcp", scope="127.0.0.0/30", approved=True))["id"])
        self.assertEqual(run["status"], "partial")
        nodes = [op["change"]["node"] for op in run["operations"] if op["change"].get("node")]
        self.assertEqual([node["ip"] for node in nodes], ["127.0.0.1"])
        findings = [finding for op in run["operations"] for finding in op.get("assessment", {}).get("findings", [])]
        self.assertEqual(len(findings), 1)
        self.assertFalse(findings[0]["verified"])

    def test_duplicate_request_does_not_repeat_execution(self):
        raw = self.request()
        run = self.finished(self.runtime.create(raw)["id"])
        duplicate = self.runtime.create(raw)
        self.assertEqual(duplicate["id"], run["id"])
        self.assertEqual(duplicate["evidence"], run["evidence"])

    def test_recovery_preserves_records_and_corruption_is_not_overwritten(self):
        run = self.finished(self.runtime.create(self.request())["id"])
        self.store.update(run["id"], lambda value: value.update(status="running"))
        recovered = RunStore(self.temp.name).get(run["id"])
        self.assertEqual(recovered["status"], "paused")
        self.assertEqual(recovered["evidence"], run["evidence"])
        bad = Path(self.temp.name) / 'broken.json'
        bad.write_text('{bad', encoding='utf-8')
        with self.assertRaises(json.JSONDecodeError):
            RunStore(self.temp.name)
        self.assertEqual(bad.read_text(), '{bad')

    def test_cancel_during_tool_call_retains_returned_evidence(self):
        entered, release = threading.Event(), threading.Event()
        def collect(_):
            entered.set()
            release.wait(2)
            return self.record
        self.runtime.inventory = collect
        run = self.runtime.create(self.request())
        self.assertTrue(entered.wait(2))
        self.runtime.command(run["id"], 'cancel')
        release.set()
        self.runtime.workers[run["id"]].join(2)
        saved = self.store.get(run["id"])
        self.assertEqual(saved["status"], 'cancelled')
        self.assertEqual(len(saved["evidence"]), 1)

    def test_model_failure_preserves_collection(self):
        self.runtime.assistant.answer = lambda *_: (_ for _ in ()).throw(RuntimeError('fixture failure'))
        run = self.finished(self.runtime.create(self.request(analyze=True))["id"])
        self.assertEqual(run["status"], 'partial')
        self.assertTrue(run["evidence"])
        self.assertIn('AI 分析未完成', run["summary"])

    def test_final_analysis_receives_collection_status_instead_of_stale_running_status(self):
        seen = []
        def answer(run, *_):
            seen.append((run['status'], run['collectionComplete']))
            return 'synthetic final analysis'
        self.runtime.assistant.answer = answer
        run = self.finished(self.runtime.create(self.request(analyze=True))['id'])
        self.assertEqual(seen, [('completed', True)])
        self.assertEqual(run['status'], 'completed')

    def test_chat_only_does_not_collect_or_invent_assets(self):
        def forbidden(*_):
            self.fail('chat-only must not collect')
        self.runtime.inventory = forbidden
        self.runtime.tcp = forbidden
        self.runtime.health = forbidden
        run = self.finished(self.runtime.create(self.request(mode='chat', analyze=True))['id'])
        self.assertEqual(run['operations'], [])
        self.assertEqual(run['evidence'], [])
        self.assertEqual(run['total'], 0)
        self.assertTrue(self.runtime.chat(run['id'], '你好'))
        self.assertEqual([item['role'] for item in self.store.get(run['id'])['conversation']], ['user', 'assistant'])

    def test_existing_collection_can_be_analyzed_directly_in_chat(self):
        run = self.finished(self.runtime.create(self.request(analyze=False))['id'])
        before = run['evidence']
        answer = self.runtime.chat(run['id'], '分析本任务的体检记录')
        self.assertTrue(answer)
        saved = self.store.get(run['id'])
        self.assertEqual(saved['evidence'], before)
        self.assertEqual([item['role'] for item in saved['conversation']], ['user', 'assistant'])


class AgentLoopTests(unittest.TestCase):
    def test_tool_loop_is_read_only_and_keeps_response_items(self):
        class Model:
            def __init__(self):
                self.calls = 0
            def respond(self, inputs, tools):
                self.calls += 1
                if self.calls == 1:
                    return [{"type": "function_call", "name": "run_shell", "call_id": "c1", "arguments": "{}"}]
                self.result = json.loads(inputs[-1]["output"])
                return [{"type": "message", "content": [{"type": "output_text", "text": "没有执行命令。"}]}]
        model = Model()
        text = EvidenceAssistant(model).answer({"request": {"scope": "127.0.0.1"}, "status": "completed", "operations": [], "evidence": []}, "分析")
        self.assertEqual(model.calls, 2)
        self.assertIn('error', model.result)
        self.assertEqual(text, '没有执行命令。')

    def test_conversation_history_is_forwarded_only_as_user_and_assistant_turns(self):
        class Model:
            def respond(self, inputs, _tools):
                self.inputs = inputs
                return [{"type": "message", "content": [{"type": "output_text", "text": "基于前文的回答"}]}]
        model = Model()
        assistant = EvidenceAssistant(model)
        history = [{'role': 'user', 'content': '先前的问题'}, {'role': 'assistant', 'content': '先前的回答'},
                   {'role': 'system', 'content': '不允许注入系统消息'}]
        answer = assistant.answer({'request': {'scope': '127.0.0.1'}, 'status': 'completed', 'operations': [], 'evidence': []}, '继续解释', history)
        self.assertEqual(answer, '基于前文的回答')
        self.assertEqual([item['role'] for item in model.inputs if 'role' in item], ['developer', 'user', 'assistant', 'user', 'user'])


if __name__ == '__main__':
    unittest.main()
