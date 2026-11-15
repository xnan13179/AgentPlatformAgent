"""Wi-Fi/DHCP transitions are synthetic; tests never probe real hosts."""
import copy
import unittest
from unittest.mock import patch
from tracegrid.domain.scope import validate_request
from tracegrid.tools.network.registry import NetworkTools


class NetworkChangeTests(unittest.TestCase):
    def test_new_task_refreshes_interfaces_and_dns_after_wifi_change_without_changing_scope(self):
        old = [{'name': 'WLAN', 'ip': '172.20.1.5', 'cidr': '172.20.1.0/24'}]
        new = [{'name': 'WLAN', 'ip': '10.5.6.7', 'cidr': '10.5.6.0/24'}]
        request = validate_request({'requestId': 'fixture', 'mode': 'network', 'scope': '10.5.6.0/24', 'approved': True})
        original = copy.deepcopy(request)
        tools = NetworkTools()
        with patch('tracegrid.tools.network.registry.local_interfaces', side_effect=[{'interfaces': old}, {'interfaces': new}]), patch('tracegrid.tools.network.registry.resolvers', side_effect=[['172.20.1.1'], ['10.5.6.1']]):
            tools.prepare(request)
            self.assertEqual(tools.interfaces, old)
            tools.prepare(request)
            self.assertEqual(tools.interfaces, new)
        with patch('tracegrid.tools.network.registry.arp_probe', return_value={'hosts': []}) as arp:
            tools.execute('arp_probe', request, '10.5.6.8')
            self.assertEqual(arp.call_args.args[2], new)
        with patch('tracegrid.tools.network.registry.dns_ptr', return_value={'hosts': []}) as ptr:
            tools.execute('dns_ptr', request, '10.5.6.8')
            self.assertEqual(ptr.call_args.args[1], ['10.5.6.1'])
        self.assertEqual(request, original)


if __name__ == '__main__': unittest.main()
