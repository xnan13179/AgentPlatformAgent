import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch
from tracegrid.domain.baseline import baseline_judge
from tracegrid.domain.health import judge
from tracegrid.tools.linux_health import linux_health
from tracegrid.tools.lynis import parse_report
from tracegrid.tools.registry import SkillRegistry


class BaselineTests(unittest.TestCase):
    def test_linux_role_sensitive_parameters_are_review_not_vulnerabilities(self):
        result = baseline_judge({'check': 'linux-ip-forward', 'available': True, 'raw': {'value': 1, 'path': '/proc/sys/net/ipv4/ip_forward'}})
        self.assertEqual(result['status'], 'review')
        self.assertIn('路由器', result['recommendation'])
        self.assertNotIn('verified', result)

    def test_file_metadata_never_requires_password_contents(self):
        record = {'check': 'linux-shadow-permissions', 'available': True, 'raw': {'path': '/etc/shadow', 'mode': 0o640, 'uid': 0}}
        self.assertEqual(baseline_judge(record)['status'], 'pass')
        record['raw']['mode'] = 0o644
        self.assertEqual(baseline_judge(record)['status'], 'review')

    def test_linux_native_commands_are_fixed_and_only_read_effective_settings(self):
        def execute(command, **kwargs):
            if command[0].endswith('sshd'):
                self.assertEqual(command[1:], ['-T'])
                return subprocess.CompletedProcess(command, 0, 'permitrootlogin no\npasswordauthentication no\npubkeyauthentication yes\n', '')
            self.assertEqual(command[1:], ['--json', 'list', 'ruleset'])
            return subprocess.CompletedProcess(command, 0, json.dumps({'nftables': [{'chain': {'hook': 'input', 'policy': 'drop'}}]}), '')
        with patch('tracegrid.tools.linux_health.shutil.which', side_effect=lambda name: '/fixture/' + name), patch('tracegrid.tools.linux_health.subprocess.run', side_effect=execute):
            records = linux_health()
        self.assertEqual([judge(record)['status'] for record in records], ['pass', 'pass'])

    def test_lynis_report_retains_warnings_without_claiming_verified_vulnerabilities(self):
        report = parse_report('lynis_version=3.1.0\nwarning[]=SSH-7408|fixture warning\nsuggestion[]=AUTH-1|fixture suggestion\n')
        self.assertEqual(len(report['warnings']), 1)
        result = judge({'check': 'lynis-audit', 'available': True, 'raw': report})
        self.assertEqual(result['status'], 'review')
        with self.assertRaises(ValueError):
            parse_report('invalid')

    def test_skill_executor_only_allows_manifest_controls(self):
        registry = SkillRegistry()
        registry.executors['linux_health'] = lambda *_: [{'check': 'run-shell', 'available': True, 'raw': {}}]
        with self.assertRaises(ValueError):
            registry.execute('Linux')
        self.assertEqual(registry.execute('other')[0]['available'], False)

    def test_windows_checks_are_not_run_on_linux(self):
        registry = SkillRegistry()
        registry.executors['windows_health'] = lambda: self.fail('Windows checks ran on Linux')
        registry.executors['linux_health'] = lambda *_: [{'check': 'linux-aslr', 'available': True, 'raw': {'path': '/proc/x', 'value': 2}}]
        with patch('tracegrid.tools.registry.lynis_health', return_value={'check': 'lynis-audit', 'available': False, 'reason': 'synthetic unavailable'}):
            records = registry.execute('Linux', extended=True)
        self.assertEqual(records[0]['check'], 'linux-aslr')
        self.assertIn('lynis-audit', [record['check'] for record in records])


if __name__ == '__main__':
    unittest.main()
