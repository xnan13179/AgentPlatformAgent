import unittest
from tracegrid.domain.health import judge
from tracegrid.tools.catalog import skill_catalog


class HealthTests(unittest.TestCase):
    def test_unknown_does_not_pass_and_disabled_profile_is_only_a_review_item(self):
        unavailable = judge({'check': 'defender-state', 'available': False})
        self.assertEqual(unavailable['status'], 'unknown')
        disabled = judge({'check': 'firewall-profiles', 'available': True,
                          'raw': [{'Name': 'Public', 'Enabled': 'False'}]})
        self.assertEqual(disabled['status'], 'review')
        self.assertIn('Public', disabled['detail'])

    def test_defender_off_does_not_claim_host_has_no_antivirus(self):
        result = judge({'check': 'defender-state', 'available': True, 'raw': {
            'AntivirusEnabled': False, 'RealTimeProtectionEnabled': False}})
        self.assertEqual(result['status'], 'review')
        self.assertIn('其他防护产品', result['detail'])

    def test_skill_is_declarative_and_read_only(self):
        skill = skill_catalog()[0]
        self.assertEqual(skill['tool'], 'windows_health')
        self.assertTrue(skill['readOnly'])


if __name__ == '__main__':
    unittest.main()
