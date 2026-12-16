"""Sparse sub-checks must not abort the whole assessment (credential audit carries no recommendation)."""
import unittest

from tracegrid.domain.health import health_assessment
from tracegrid.domain.network.review import service_assessment


class SparseCheckTests(unittest.TestCase):
    def test_health_assessment_tolerates_missing_recommendation(self):
        asset = {'id': 'a1', 'name': 'host', 'ip': '10.0.0.5', 'services': []}
        checks = [{'id': 'credential-audit-redis-admin', 'title': 'REDIS 默认凭据 admin',
                   'status': 'review', 'detail': '接受内置默认口令组合', 'evidence': 'ev-1'}]
        result = health_assessment(asset, checks)
        self.assertEqual(len(result['findings']), 1)
        self.assertEqual(result['findings'][0]['description'], '接受内置默认口令组合')
        self.assertTrue(result['findings'][0]['recommendation'])

    def test_service_assessment_keeps_credential_finding(self):
        asset = {'id': 'a1', 'name': 'host', 'ip': '10.0.0.5', 'services': ['TCP/6379 · redis']}
        check = {'id': 'credential_audit-6379', 'title': '默认口令与弱口令验证 · TCP/6379',
                 'status': 'review', 'detail': '命中默认凭据', 'evidence': 'ev-1',
                 'findings': [{'id': 'credential_audit-6379-redis-admin', 'issueKey': 'redis-admin',
                               'title': 'REDIS 服务接受默认口令', 'severity': 'high', 'category': '默认凭据',
                               'description': '接受 admin/admin', 'recommendation': '改密',
                               'evidence': 'ev-1', 'port': 6379, 'detector': 'credential_audit',
                               'cves': [], 'status': '命中默认凭据，需立即处置', 'verified': True}],
                 'subchecks': [{'id': 'credential_audit-6379-redis-admin', 'title': 'REDIS 默认凭据 admin',
                                'status': 'review', 'detail': '接受内置默认口令组合', 'evidence': 'ev-1'}]}
        result = service_assessment(asset, [check])
        self.assertTrue(result['findings'])
        self.assertEqual(result['severity'], 'high')


if __name__ == '__main__':
    unittest.main()
