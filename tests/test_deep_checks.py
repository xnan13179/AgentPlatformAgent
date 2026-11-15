"""Audits use fixed arguments and synthetic protocol output, never real hosts."""
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from tracegrid.tools.network.nse import nse_audit, parse_scripts
from tracegrid.domain.network.review import review_service
from tracegrid.tools.host_actions import HostActions
from tracegrid.tools.network.verification import verify_response


class DeepCheckTests(unittest.TestCase):
    def test_nse_fixed_scripts_cannot_expand_target_ports_or_invoke_shell(self):
        def run(args, **kwargs):
            self.assertEqual(args[-1], '10.0.0.8')
            self.assertNotIn('shell', kwargs)
            self.assertEqual(args[args.index('-p') + 1], '445')
            self.assertEqual(args[args.index('--script') + 1], 'smb-vuln-ms17-010')
            Path(args[args.index('-oX') + 1]).write_text('<nmaprun><host><address addrtype="ipv4" addr="10.0.0.8"/><hostscript><script id="smb-vuln-ms17-010" output="State: VULNERABLE"/></hostscript></host></nmaprun>')
            return SimpleNamespace(returncode=0)
        with patch('tracegrid.tools.network.nse.executable', return_value='fixture-nmap'), patch('tracegrid.tools.network.nse.subprocess.run', side_effect=run):
            result = nse_audit('nmap_smb_vuln', '10.0.0.8', 445)
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(review_service('nmap_smb_vuln', result, 'e1')['status'], 'review')
        with self.assertRaises(ValueError): nse_audit('nmap_smb_vuln', '10.0.0.8', 22)

    def test_no_script_result_is_unknown_not_pass_and_entities_are_rejected(self):
        self.assertEqual(review_service('nmap_ssh_audit', {'available': True, 'port': 22, 'scripts': []}, 'e1')['status'], 'unknown')
        with self.assertRaises(ValueError): parse_scripts('<!ENTITY x "x"><nmaprun/>', '10.0.0.8', 22, [])

    def test_selected_host_control_does_not_execute_the_entire_windows_audit(self):
        with patch('tracegrid.tools.host_actions.platform.system', return_value='Windows'), patch('tracegrid.tools.windows_baseline.subprocess.run', return_value=SimpleNamespace(returncode=0, stdout='{"EnableLUA":1}')) as execute:
            result = HostActions().execute('windows-uac', {})
        self.assertEqual(result['check'], 'windows-uac')
        execute.assert_called_once()
        self.assertIn('EnableLUA', execute.call_args.args[0][-1])
        self.assertNotIn('Get-HotFix', execute.call_args.args[0][-1])

    def test_verification_uses_each_protocol_even_when_icmp_has_no_reply(self):
        request = {'ports': [445], 'udpPorts': [3702], 'timeout': .3}
        with patch('tracegrid.tools.network.verification.icmp_echo', return_value={'reply': False}) as icmp, patch('tracegrid.tools.network.verification.check_target', return_value={'target': '10.0.0.8', 'ports': [{'port': 445, 'status': 'closed'}]}) as tcp, patch('tracegrid.tools.network.verification.udp_discovery', return_value={'hosts': []}) as udp:
            result = verify_response('10.0.0.8', request)
        self.assertEqual(result['hosts'][0]['ip'], '10.0.0.8')
        for tool in (icmp, tcp, udp): tool.assert_called_once()

    def test_multiple_protocol_replies_from_one_address_are_one_resource(self):
        request = {'ports': [445], 'udpPorts': [3702], 'timeout': .3}
        with patch('tracegrid.tools.network.verification.icmp_echo', return_value={'available': True, 'reply': True}), patch('tracegrid.tools.network.verification.check_target', return_value={'target': '10.0.0.8', 'ports': [{'port': 445, 'status': 'open'}]}), patch('tracegrid.tools.network.verification.udp_discovery', return_value={'available': True, 'hosts': [{'ip': '10.0.0.8', 'services': [{'port': 3702, 'protocol': 'udp', 'status': 'open'}]}]}):
            result = verify_response('10.0.0.8', request)
        self.assertEqual(len(result['hosts']), 1)
        self.assertEqual(len(result['hosts'][0]['services']), 2)
        self.assertTrue(all(record['available'] for record in result['records']))


if __name__ == '__main__': unittest.main()
