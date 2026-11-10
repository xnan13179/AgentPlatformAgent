import json
import subprocess
import unittest
from unittest.mock import patch
from tracegrid.tools.interfaces import normalize, local_interfaces


class InterfaceTests(unittest.TestCase):
    def test_default_route_first_exact_mask_large_network_not_silently_shrunk(self):
        rows = normalize([{'name': 'VM', 'ip': '192.168.20.1', 'prefix': 24},
                          {'name': 'LAN', 'ip': '172.26.233.34', 'prefix': 19, 'defaultRoute': True},
                          {'name': 'public', 'ip': '8.8.8.8', 'prefix': 24},
                          {'name': 'link-local', 'ip': '169.254.1.2', 'prefix': 16}])
        self.assertEqual(rows[0]['cidr'], '172.26.224.0/19')
        self.assertTrue(rows[0]['scanAllowed'])
        self.assertEqual(rows[0]['addresses'], 8192)
        self.assertEqual(len(rows), 2)

    def test_windows_inventory_is_read_only_and_does_not_probe(self):
        result = subprocess.CompletedProcess([], 0, json.dumps([{'name': 'fixture', 'ip': '10.1.2.3', 'prefix': 24}]).encode(), b'')
        with patch('tracegrid.tools.interfaces.platform.system', return_value='Windows'), patch('tracegrid.tools.interfaces.subprocess.run', return_value=result) as runner:
            record = local_interfaces()
        self.assertEqual(record['interfaces'][0]['cidr'], '10.1.2.0/24')
        self.assertNotIn('Test-NetConnection', runner.call_args.args[0][-1])

    def test_linux_reads_ip_json_and_default_route(self):
        replies = [subprocess.CompletedProcess([], 0, json.dumps([{'ifname':'eth0','addr_info':[{'family':'inet','local':'10.2.3.4','prefixlen':24}]}]).encode(), b''),
                   subprocess.CompletedProcess([], 0, b'[{"dev":"eth0"}]', b'')]
        with patch('tracegrid.tools.interfaces.platform.system', return_value='Linux'), patch('tracegrid.tools.interfaces.subprocess.run', side_effect=replies):
            record = local_interfaces()
        self.assertTrue(record['interfaces'][0]['defaultRoute'])
        self.assertEqual(record['interfaces'][0]['ip'], '10.2.3.4')

    def test_darwin_reads_ifconfig_and_default_route(self):
        route = subprocess.CompletedProcess([], 0, 'interface: en0\n', '')
        listing = subprocess.CompletedProcess([], 0, 'lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\nen0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 10.9.8.7 netmask 0xffffff00 broadcast 10.9.8.255\n', '')
        with patch('tracegrid.tools.interfaces.platform.system', return_value='Darwin'), patch('tracegrid.tools.interfaces.subprocess.run', side_effect=[route, listing]):
            record = local_interfaces()
        self.assertEqual(record['interfaces'][0]['ip'], '10.9.8.7')
        self.assertEqual(record['interfaces'][0]['cidr'], '10.9.8.0/24')
        self.assertTrue(record['interfaces'][0]['defaultRoute'])


if __name__ == '__main__': unittest.main()
