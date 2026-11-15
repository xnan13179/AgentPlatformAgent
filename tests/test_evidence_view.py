import unittest
from tracegrid.application.operations import operation, evidence
from tracegrid.domain.evidence_view import evidence_view


class EvidenceViewTests(unittest.TestCase):
    def test_cache_is_not_presented_as_live_or_as_raw_dict(self):
        result = evidence_view('neighbor_inventory', {'available': True, 'hosts': [
            {'ip': '10.2.0.2', 'mac': 'AA-BB-CC-DD-EE-FF'}]})
        self.assertIn('缓存', ''.join(result['limitations']))
        self.assertIn('10.2.0.2', ''.join(result['observations']))
        self.assertFalse(any("'hosts':" in value for value in result['observations']))

    def test_no_reply_does_not_claim_absent_hosts(self):
        result = evidence_view('tcp_connect', {'available': True, 'status': 'completed',
            'hosts': [], 'attempted': 64, 'records': []})
        self.assertIn('不能据此认定', ''.join(result['limitations']))
        self.assertIn({'label': '已检查地址', 'value': '64'}, result['facts'])

    def test_missing_tool_is_skipped_and_does_not_pass(self):
        result = evidence_view('tls_certificate', {'available': False, 'status': 'skipped', 'reason': '没有适用的 TLS 服务'})
        self.assertEqual(result['status'], '已跳过')
        self.assertNotIn('验证通过', str(result))

    def test_begin_operation_has_no_fabricated_evidence_reference(self):
        run = {'id': 'test', 'operations': [], 'evidence': []}
        item = operation(run, '开始 · HTTP 检查', '准备执行')
        self.assertEqual(item['evidence'], '')
        self.assertNotIn('result', item)

    def test_actual_result_attached_to_operation_without_changing_raw_record(self):
        run = {'id': 'test', 'operations': [], 'evidence': []}
        raw = {'available': True, 'target': '10.2.0.2', 'ports': [{'port': 443, 'status': 'open'}]}
        ref = evidence(run, 'tcp-connect', raw)
        item = operation(run, 'TCP 检查', '已有响应', evidence=ref)
        self.assertEqual(run['evidence'][0]['record'], raw)
        self.assertIn('TCP/443：可连接', item['result']['observations'])

    def test_diagnostic_json_becomes_labeled_observations(self):
        result = evidence_view('diagnostic-command', {'available': True, 'status': 'completed',
            'output': '[{"IPAddress":"10.2.0.2","InterfaceAlias":"Wi-Fi"}]'})
        self.assertEqual(result['observations'], ['IP：10.2.0.2 · 网卡：Wi-Fi'])


if __name__ == '__main__':
    unittest.main()
