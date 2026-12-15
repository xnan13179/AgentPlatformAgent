import http.server
import threading
import unittest
from unittest.mock import patch
from tracegrid.tools.network.registry import capabilities
from tracegrid.tools.network.fast_discovery import fast_port_discovery
from tracegrid.tools.network.fingerprint import service_fingerprint, _WEB_SIGNATURES, mmh3_32
from tracegrid.tools.network.js_audit import js_audit
from tracegrid.tools.network.app_exposure import app_exposure_audit, RULES as EXPOSURE_RULES
from tracegrid.tools.network.dir_audit import dir_audit
from tracegrid.tools.network.domain_intel import domain_intel
from tracegrid.tools.network.web_posture import web_posture_audit
from tracegrid.tools.network.subdomains import _SOURCES, _API_SOURCES


class _FixtureHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header('Allow', 'GET, HEAD, OPTIONS, TRACE, PUT')
        self.end_headers()

    def do_GET(self):
        if self.path == '/':
            body = b'<html><head><title>Swagger Demo</title></head><body><script src="/app.js"></script><a href="/search?q=1">search</a><form method="post" action="/login"><input type="password" name="pwd"></form></body></html>'
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.send_header('Server', 'nginx/1.24.0')
            self.end_headers()
            self.wfile.write(body)
        elif self.path == '/favicon.ico':
            self.send_response(200)
            self.send_header('Content-Type', 'image/x-icon')
            self.end_headers()
            self.wfile.write(b'\x00\x00\x01\x00tracegrid-icon')
        elif self.path == '/app.js':
            body = b'const api = "/api/v1/admin/users"; const k = "LTAI5tAbCdEfGhIjKlMnOpQr"; const intra = "10.12.34.56";'
            self.send_response(200)
            self.send_header('Content-Type', 'application/javascript')
            self.end_headers()
            self.wfile.write(body)
        elif self.path == '/app.js.map':
            body = b'{"version":3,"sources":["src/app.ts"],"names":[],"mappings":"AAAA"}'
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(body)
        elif self.path == '/swagger-ui.html':
            body = b'<html><title>Swagger UI</title><body>swagger-ui</body></html>'
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(body)
        elif self.path == '/robots.txt':
            body = b'User-agent: *\nDisallow: /admin/\n'
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(body)
        elif self.path == '/debug/pprof/':
            body = b'<html><body>/debug/pprof/ profiles</body></html>'
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith('/search?'):
            body = f'<html><body>Result: {self.path}</body></html>'.encode()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


class NativeCapabilitiesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _FixtureHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_native_capabilities_registered_and_pure_python_ready(self):
        caps = {item['id']: item for item in capabilities()}
        for expected in ('fast_port_discovery', 'service_fingerprint', 'js_audit',
                         'service_auth_audit', 'app_exposure_audit', 'dir_audit', 'web_posture_audit',
                         'passive_subdomain_discovery', 'domain_intel'):
            self.assertIn(expected, caps)
            self.assertTrue(caps[expected]['available'])
            self.assertEqual(caps[expected]['implementation'], 'python')
        self.assertEqual(len(_SOURCES) + len(_API_SOURCES), 22)
        self.assertGreaterEqual(len(_WEB_SIGNATURES), 115)
        self.assertGreaterEqual(len(EXPOSURE_RULES), 32)
        self.assertIsInstance(mmh3_32(b'tracegrid'), int)

    def test_native_discovery_fingerprint_js_exposure_and_posture_loopback(self):
        alive = fast_port_discovery('127.0.0.1/32', [self.port], timeout=1.0, target='127.0.0.1')
        self.assertTrue(alive['available'])
        self.assertTrue(any(h['ip'] == '127.0.0.1' for h in alive['hosts']))

        fp = service_fingerprint('127.0.0.1', [self.port], timeout=1.0, scheme='http')
        self.assertTrue(fp['available'])
        self.assertIn('Nginx', fp['webApps'])
        self.assertIn('faviconHash', fp['services'][0])

        js = js_audit('127.0.0.1', self.port, timeout=2.0)
        self.assertTrue(js['available'])
        self.assertIn('aliyun_ak_id', js['observations']['secretRuleTypes'])
        self.assertIn('/api/v1/admin/users', js['endpoints'])
        self.assertEqual(js['sourcemaps'], ['/app.js.map'])
        self.assertIn('10.12.34.56', js['internalAddresses'])
        self.assertNotIn('LTAI5tAbCdEfGhIjKlMnOpQr', str(js))

        cfg = app_exposure_audit('127.0.0.1', self.port, timeout=2.0, template_ids=['swagger-ui-exposed'])
        self.assertTrue(cfg['available'])
        self.assertEqual([m['templateId'] for m in cfg['matches']], ['swagger-ui-exposed'])

        posture = web_posture_audit('127.0.0.1', self.port, timeout=2.0)
        self.assertTrue(posture['available'])
        self.assertGreaterEqual(posture['observations']['cleartextPasswordForms'], 1)
        self.assertIn('TRACE', posture['observations']['dangerousHttpMethods'])

        dirs = dir_audit('127.0.0.1', self.port, timeout=1.5)
        self.assertTrue(dirs['available'])
        found_paths = {item['path'] for item in dirs['discoveredPaths']}
        self.assertIn('/robots.txt', found_paths)
        self.assertIn('/debug/pprof/', found_paths)
        self.assertGreaterEqual(dirs['observations']['sensitivePathsFound'], 1)

        with patch('tracegrid.tools.network.domain_intel._doh_query', side_effect=lambda name, rtype, _t=4.0: {
            ('example.com', 'A'): ['93.184.216.34'],
            ('example.com', 'CNAME'): ['edge.cdn.cloudflare.net'],
            ('example.com', 'MX'): ['10 mail.example.com'],
            ('example.com', 'TXT'): ['v=spf1 +all'],
            ('_dmarc.example.com', 'TXT'): [],
        }.get((name, rtype), [])):
            intel = domain_intel('example.com', timeout=1.0)
            self.assertTrue(intel['available'])
            self.assertTrue(intel['cdn']['detected'])
            self.assertEqual(intel['cdn']['vendor'], 'Cloudflare')
            check_ids = {c['id'] for c in intel['checks']}
            self.assertIn('dns-spf-permissive', check_ids)
            self.assertIn('dns-dmarc-missing', check_ids)


if __name__ == '__main__':
    unittest.main()
