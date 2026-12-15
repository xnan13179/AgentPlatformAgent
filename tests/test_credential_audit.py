"""Opt-in credential audit: gated by task flag, tiny dictionary, no password stored."""
import socket
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tracegrid.domain.network.issues import issues
from tracegrid.domain.scope import validate_request
from tracegrid.tools.network import credential_audit
from tracegrid.tools.network.registry import NetworkTools


class ScopeGateTests(unittest.TestCase):
    def test_flag_requires_network_mode(self):
        base = {'requestId': 'r-1', 'mode': 'network', 'scope': '192.168.50.0/24', 'approved': True,
                'ports': [21, 22], 'timeout': .5}
        self.assertTrue(validate_request({**base, 'credentialAudit': True})['credentialAudit'])
        self.assertFalse(validate_request(base)['credentialAudit'])
        with self.assertRaises(ValueError):
            validate_request({**base, 'mode': 'local', 'credentialAudit': True})
        with self.assertRaises(ValueError):
            validate_request({**base, 'credentialAudit': 'yes'})


class GatingTests(unittest.TestCase):
    def test_capability_is_hidden_without_task_flag(self):
        tools = NetworkTools()
        capabilities = tools.capabilities()
        item = next(item for item in capabilities if item['id'] == 'credential_audit')
        self.assertFalse(item['available'])
        self.assertIn('未勾选默认口令验证', item['reason'])

    def test_capability_is_offered_with_task_flag(self):
        tools = NetworkTools()
        tools.credential_audit = True
        item = next(item for item in tools.capabilities() if item['id'] == 'credential_audit')
        self.assertTrue(item['available'])

    def test_executor_refuses_without_flag(self):
        tools = NetworkTools()
        result = tools.execute('credential_audit', {'scope': '192.168.50.0/24', 'ports': [21], 'timeout': .5},
                               target='192.168.50.8', ports=[21])
        self.assertEqual(result['status'], 'skipped')
        self.assertIn('未显式授权', result['reason'])


class FakeSocket:
    def __init__(self, replies):
        self.replies = list(replies)
        self.sent = []

    def settimeout(self, value):
        pass

    def sendall(self, data):
        self.sent.append(data.decode())

    def recv(self, size):
        if not self.replies:
            return b''
        return self.replies.pop(0).encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class ProtocolTests(unittest.TestCase):
    def _run(self, service, replies):
        fake = FakeSocket(replies)
        with patch.object(credential_audit.socket, 'create_connection', return_value=fake):
            return credential_audit.credential_audit('192.168.50.8', 21 if service == 'ftp' else 6379,
                                                     timeout=.5, service=service), fake

    def test_ftp_default_password_is_reported_without_password(self):
        # admin/admin 成功，之后必须立刻停止。
        replies = ['220 ftp', '331 need pass', '230 logged in', '220 ftp']
        result, fake = self._run('ftp', replies)
        self.assertEqual(len(result['matches']), 1)
        match = result['matches'][0]
        self.assertEqual(match['service'], 'ftp')
        self.assertEqual(match['username'], 'admin')
        # 口令可以出现在协议字节里（这是登录本身），但绝不能出现在证据/摘要文本中。
        self.assertNotIn('password', repr(result).lower())
        self.assertNotIn('secret', repr(result).lower())
        self.assertTrue(result['reason'].startswith('默认口令验证尝试 1 组'))

    def test_redis_wrong_password_reports_unknown_not_finding(self):
        replies = ['-ERR invalid password'] * 20
        result, _ = self._run('redis', replies)
        self.assertEqual(result['matches'], [])
        self.assertGreaterEqual(result['attempts'], 1)
        self.assertIn('未命中不代表口令安全', result['reason'])

    def test_service_refusing_connections_stops_early(self):
        with patch.object(credential_audit.socket, 'create_connection',
                          side_effect=ConnectionRefusedError('refused')):
            result = credential_audit.credential_audit('192.168.50.8', 21, timeout=.5, service='ftp')
        self.assertEqual(result['matches'], [])
        self.assertIn('连续拒绝', result['reason'])

    def test_unsupported_protocol_is_honest_about_scope(self):
        result = credential_audit.credential_audit('192.168.50.8', 445, timeout=.5)
        self.assertEqual(result['attempts'], 0)
        self.assertIn('未执行任何登录尝试', result['reason'])


class IssueTests(unittest.TestCase):
    def test_findings_are_confirmed_and_high(self):
        result = {'available': True, 'port': 21, 'matches': [
            {'service': 'ftp', 'username': 'admin', 'severity': 'high', 'detail': '接受默认口令组合'}]}
        findings = issues('credential_audit', result, 'evidence-1')
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]['severity'], 'high')
        self.assertEqual(findings[0]['category'], '默认凭据')
        self.assertEqual(findings[0]['status'], '命中默认凭据，需立即处置')
        self.assertTrue(findings[0]['verified'])
        self.assertNotIn('password', repr(findings[0]).lower())


if __name__ == '__main__':
    unittest.main()
