"""Explicit manual integration check: real SDKs against one temporary HTTP listener on 127.0.0.1 only.

Not part of ordinary tests. No LAN addresses, model credentials or persistent target data are used.
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
import threading

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tracegrid.tools.network.sdk import sdk_execute


class Handler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200)
        self.send_header('Content-Length', '0')
        self.end_headers()
    def log_message(self, *args): pass


if __name__ == '__main__':
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_port
        discovery = sdk_execute('naabu', '127.0.0.1/32', [port], .5)
        review = sdk_execute('nuclei', '127.0.0.1/32', [port], .5, '127.0.0.1')
        if not discovery or not discovery.get('available') or not any(host['ip'] == '127.0.0.1' for host in discovery.get('hosts', [])):
            raise SystemExit('Naabu SDK loopback check failed: ' + json.dumps(discovery))
        if not review or not review.get('available') or not review.get('matches'):
            raise SystemExit('Nuclei SDK loopback baseline check failed: ' + json.dumps(review))
        print('PASS: actual Naabu and Nuclei SDKs, temporary loopback listener only; no LAN scan or model call.')
    finally:
        server.shutdown()
        server.server_close()
