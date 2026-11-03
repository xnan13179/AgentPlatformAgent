import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from ..tools.catalog import skill_catalog
from ..tools.network.registry import capabilities as network_capabilities
from ..tools.interfaces import local_interfaces
from ..domain.run_state import retryable


def run_snapshot(run):
    return {**run, 'retryable': retryable(run)}


def make_server(settings, runtime):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            pass  # No credentials, task contents or model payloads in access logs.

        def reply(self, status, body):
            encoded = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(encoded)

        def dispatch(self):
            if self.headers.get("Origin") is not None or self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}":
                return self.reply(403, {"error": "只接受本机客户端请求"})
            provided = self.headers.get("Authorization", "")
            if not hmac.compare_digest(provided, "Bearer " + settings.token):
                return self.reply(401, {"error": "本机服务令牌无效"})
            try:
                path = urlsplit(self.path).path
                parts = path.strip("/").split("/")
                if self.command == "GET" and path == "/v1/status":
                    return self.reply(200, {"schemaVersion": 1, "name": "TraceGrid Local Agent", "version": "0.1.0",
                                           "model": settings.model, "modelConfigured": bool(settings.api_key),
                                           "capabilities": ["local-inventory", "tcp-connect", "network-workflow", "network-batch-discovery", "windows-health", "linux-health", "exposure-rules", "evidence-chat"],
                                           "networkTools": network_capabilities(),
                                           "network": local_interfaces(),
                                           "skills": skill_catalog()})
                body = {}
                if self.command == "POST":
                    length = int(self.headers.get("Content-Length", "0"))
                    if not 0 < length <= 65536:
                        return self.reply(400, {"error": "请求大小无效"})
                    body = json.loads(self.rfile.read(length))
                    if not isinstance(body, dict):
                        raise ValueError("请求必须为对象")
                if self.command == "POST" and path == "/v1/runs":
                    return self.reply(200, run_snapshot(runtime.create(body)))
                if self.command == 'POST' and path == '/v1/chat':
                    chat = {'requestId': body.get('requestId'), 'scope': body.get('scope', '127.0.0.1'),
                            'mode': 'chat', 'analyze': True, 'note': ''}
                    run = runtime.create(chat)
                    return self.reply(200, {'run': runtime.store.get(run['id']), 'answer': runtime.chat(run['id'], body.get('question'))})
                if len(parts) >= 3 and parts[:2] == ["v1", "runs"]:
                    run_id = parts[2]
                    if self.command == "GET" and len(parts) == 3:
                        return self.reply(200, run_snapshot(runtime.store.get(run_id)))
                    if self.command == "POST" and parts[3:] == ["commands"]:
                        return self.reply(200, run_snapshot(runtime.command(run_id, body.get("action"))))
                    if self.command == "POST" and parts[3:] == ["chat"]:
                        return self.reply(200, {"text": runtime.chat(run_id, body.get("question"))})
                self.reply(404, {"error": "接口不存在"})
            except KeyError:
                self.reply(404, {"error": "任务不存在"})
            except (ValueError, TypeError):
                self.reply(400, {"error": "请求参数无效，请核对范围、端口和执行状态"})
            except Exception:
                self.reply(502, {"error": "执行或模型请求失败，已有任务证据保留"})

        do_GET = dispatch
        do_POST = dispatch

    server = ThreadingHTTPServer(("127.0.0.1", settings.port), Handler)
    server.daemon_threads = True
    return server
