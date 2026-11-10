"""Protocol bytes, subprocesses and collectors are synthetic; no real probes in this suite."""
import ctypes
import ipaddress
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from tracegrid.domain.scope import validate_request, DEFAULT_TCP_PORTS
from tracegrid.domain.network.plan import validate_plan
from tracegrid.application.network_projection import inventory, observe_hosts
from tracegrid.application.network_execution import execute_unit
from tracegrid.application.runtime import Runtime
from tracegrid.storage.runs import RunStore
from test_network import Assistant
from tracegrid.tools.network.arp import on_link, parse_reply as arp_reply, windows_resolve, arp_probe
from tracegrid.tools.network.nmap import nmap_scan, parse_xml
from tracegrid.tools.network.udp_discovery import query, dns_name, parse_reply
from tracegrid.tools.network.registry import NetworkTools
from tracegrid.model.task_snapshot import evidence_view, task_snapshot


def host_xml(ip, ports='', reason='user-set'):
    return f'<host><status state="up" reason="{reason}"/><address addr="{ip}" addrtype="ipv4"/><ports>{ports}</ports></host>'


class MultiDiscoveryTests(unittest.TestCase):
    def request(self, scope='10.0.0.0/24', **changes):
        return validate_request({'requestId': 'multi-fixture', 'scope': scope, 'mode': 'network', 'approved': True, **changes})

    def test_default_ports_cover_devices_databases_windows_and_explicit_udp(self):
        request = self.request()
        self.assertEqual(len(DEFAULT_TCP_PORTS), 32)
        self.assertTrue({135, 445, 1433, 3306, 3389, 5432, 631, 9100}.issubset(request['ports']))
        self.assertEqual(request['udpPorts'], [137, 1900, 3702, 5353])
        self.assertEqual(self.request(udpPorts=[])['udpPorts'], [])
        with self.assertRaises(ValueError): self.request(udpPorts=[161])

    def test_model_cannot_omit_independent_discovery_paths_even_for_large_prefix(self):
        plan = validate_plan({'summary': 'fixture', 'steps': [
            {'id': 'tcp', 'tool': 'tcp_connect', 'dependsOn': [], 'reason': 'fixture'},
            {'id': 'risk', 'tool': 'exposure_review', 'dependsOn': [], 'reason': 'fixture'}]})
        tools = [step['tool'] for step in plan['steps']]
        self.assertTrue({'arp_probe', 'nmap_discovery', 'udp_discovery', 'icmp_echo'}.issubset(tools))
        self.assertTrue(all(tools.index(tool) < tools.index('exposure_review') for tool in ('arp_probe', 'nmap_discovery', 'udp_discovery')))

    def test_nmap_pn_requires_real_reply_including_collapsed_closed_ports(self):
        opened = '<port protocol="tcp" portid="445"><state state="open"/></port>'
        closed = '<extraports state="closed" count="32"><extrareasons reason="conn-refused" count="32"/></extraports>'
        filtered = '<extraports state="filtered" count="32"><extrareasons reason="no-response" count="32"/></extraports>'
        xml = '<nmaprun>' + host_xml('10.0.0.1', opened) + host_xml('10.0.0.2', closed) + host_xml('10.0.0.3', filtered) + '</nmaprun>'
        hosts = parse_xml(xml, '10.0.0.0/24', [445])
        self.assertEqual([host['ip'] for host in hosts], ['10.0.0.1', '10.0.0.2'])
        self.assertEqual(hosts[1]['services'], [])
        self.assertEqual(hosts[1]['reason'], 'tcp-refused')

    def test_nmap_partial_xml_keeps_completed_hosts_and_tool_diagnostics(self):
        xml = '<nmaprun>' + host_xml('10.0.0.2', '<port protocol="tcp" portid="80"><state state="open"/></port>') + '<host><status'
        def process(args, **kwargs):
            self.assertIn('-sT', args); self.assertIn('-Pn', args); self.assertNotIn('-sn', args)
            self.assertNotIn('-sV', args); self.assertNotIn('shell', kwargs)
            Path(args[args.index('-oX') + 1]).write_text(xml)
            raise subprocess.TimeoutExpired(args, 60, stderr=b'fixture timeout')
        with patch('tracegrid.tools.network.nmap.resolve_binary', return_value='fixture-nmap'), patch('tracegrid.tools.network.nmap.subprocess.run', side_effect=process):
            result = nmap_scan('10.0.0.0/25', [80], discovery=True)
        self.assertEqual(result['status'], 'partial')
        self.assertEqual(result['hosts'][0]['ip'], '10.0.0.2')
        self.assertIn('fixture timeout', result['diagnostic'])

    def test_scanner_success_schema_survives_batch_persistence_and_one_failed_child(self):
        def process(args, **kwargs):
            output = Path(args[args.index('-oX') + 1])
            output.write_text('<nmaprun>' + host_xml('10.0.0.2', '<port protocol="tcp" portid="80"><state state="open"/></port>') + '</nmaprun>')
            return subprocess.CompletedProcess(args, 0)
        tools = NetworkTools()
        with patch('tracegrid.tools.network.nmap.resolve_binary', return_value='fixture-nmap'), patch('tracegrid.tools.network.nmap.subprocess.run', side_effect=process):
            result = execute_unit(tools, 'nmap_discovery', self.request(ports=[80]), {'target': None, 'ports': [], 'scopes': ['10.0.0.0/25']})
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['records'][0]['scannedPorts'], [80])
        self.assertEqual(result['hosts'][0]['ip'], '10.0.0.2')

        class OneFails:
            def execute(self, tool, request, *args):
                if request['scope'] == '10.0.0.128/25': raise OSError('fixture')
                return {'available': True, 'status': 'completed', 'hosts': [{'ip': '10.0.0.2', 'services': []}]}
        result = execute_unit(OneFails(), 'nmap_discovery', self.request(), {'target': None, 'ports': [], 'scopes': ['10.0.0.0/25', '10.0.0.128/25']})
        self.assertEqual(result['status'], 'partial')
        self.assertEqual(result['hosts'][0]['ip'], '10.0.0.2')

    def test_nmap_host_timeouts_are_partial_even_when_process_exits_successfully(self):
        def process(args, **kwargs):
            Path(args[args.index('-oX') + 1]).write_text('<nmaprun><host timedout="true"><status state="up" reason="user-set"/><address addr="10.0.0.3" addrtype="ipv4"/></host></nmaprun>')
            return subprocess.CompletedProcess(args, 0)
        with patch('tracegrid.tools.network.nmap.resolve_binary', return_value='fixture-nmap'), patch('tracegrid.tools.network.nmap.subprocess.run', side_effect=process):
            result = nmap_scan('10.0.0.0/25', [80], discovery=True)
        self.assertEqual(result['status'], 'partial')
        self.assertEqual(result['hostTimeouts'], 1)
        self.assertEqual(result['hosts'], [])

    def test_full_discovery_port_budget_is_not_cut_short_by_fixed_host_timeout(self):
        def process(args, **kwargs):
            ports = args[args.index('-p') + 1].split(',')
            self.assertEqual(len(ports), 32)
            self.assertGreater(int(args[args.index('--host-timeout') + 1][:-1]), 128 * 32 / 128 * 2)
            self.assertEqual(args[args.index('--min-parallelism') + 1], '128')
            Path(args[args.index('-oX') + 1]).write_text('<nmaprun/>')
            return subprocess.CompletedProcess(args, 0)
        with patch('tracegrid.tools.network.nmap.resolve_binary', return_value='fixture-nmap'), patch('tracegrid.tools.network.nmap.subprocess.run', side_effect=process):
            self.assertEqual(nmap_scan('10.0.0.0/25', DEFAULT_TCP_PORTS, discovery=True)['status'], 'completed')

    def test_arp_replies_must_match_target_source_and_on_link_scope(self):
        interface = {'ip': '10.0.0.1', 'cidr': '10.0.0.0/24', 'name': 'fixture'}
        self.assertEqual(on_link('10.0.0.2', [interface]), interface)
        self.assertIsNone(on_link('10.0.1.2', [interface]))
        with patch('tracegrid.tools.network.arp.windows_resolve') as resolve:
            self.assertEqual(arp_probe('10.0.1.2', .5, [interface])['status'], 'skipped')
            resolve.assert_not_called()
        mac = bytes.fromhex('020000000002')
        frame = b'\0' * 12 + b'\x08\x06' + struct.pack('!HHBBH', 1, 0x0800, 6, 4, 2)
        frame += mac + socket.inet_aton('10.0.0.2') + b'\0' * 6 + socket.inet_aton('10.0.0.1')
        self.assertEqual(arp_reply(frame, '10.0.0.2', '10.0.0.1'), '02:00:00:00:00:02')
        self.assertIsNone(arp_reply(frame, '10.0.0.3', '10.0.0.1'))
        self.assertIsNone(arp_reply(frame[:30], '10.0.0.2', '10.0.0.1'))

    def test_windows_arp_uses_explicit_source_and_never_claims_echo(self):
        class Function:
            def __call__(self, dest, source, buffer, length):
                self.dest, self.source = dest, source
                ctypes.memmove(buffer, bytes.fromhex('020000000002'), 6)
                ctypes.cast(length, ctypes.POINTER(ctypes.c_uint32))[0] = 6
                return 0
        fn = Function(); api = type('API', (), {'SendARP': fn})()
        with patch.object(ctypes, 'WinDLL', return_value=api, create=True):
            self.assertEqual(windows_resolve('10.0.0.2', '10.0.0.1'), '02:00:00:00:00:02')
        self.assertEqual(fn.dest, struct.unpack('=I', socket.inet_aton('10.0.0.2'))[0])
        with patch('tracegrid.tools.network.arp.platform.system', return_value='Windows'), patch('tracegrid.tools.network.arp.windows_resolve', return_value='02:00:00:00:00:02'):
            result = arp_probe('10.0.0.2', .5, [{'ip': '10.0.0.1', 'cidr': '10.0.0.0/24'}])
        self.assertFalse(result['hosts'][0]['liveReply'])
        self.assertIn('缓存', result['reason'])

    def test_darwin_arp_uses_neighbor_cache_and_marks_fresh_resolution(self):
        with patch('tracegrid.tools.network.arp.platform.system', return_value='Darwin'), patch('tracegrid.tools.network.arp.read_neighbor', side_effect=[None, '02:00:00:00:00:09']), patch('tracegrid.tools.network.arp.socket.socket') as opened:
            result = arp_probe('10.0.0.2', .2, [{'ip': '10.0.0.1', 'cidr': '10.0.0.0/24', 'name': 'en0'}])
        opened.return_value.__enter__.return_value.sendto.assert_called_once()
        self.assertTrue(result['hosts'][0]['liveReply'])
        self.assertEqual(result['hosts'][0]['mac'], '02:00:00:00:00:09')
        with patch('tracegrid.tools.network.arp.platform.system', return_value='Darwin'), patch('tracegrid.tools.network.arp.read_neighbor', return_value='02:00:00:00:00:08'), patch('tracegrid.tools.network.arp.socket.socket') as opened:
            cached = arp_probe('10.0.0.2', .2, [{'ip': '10.0.0.1', 'cidr': '10.0.0.0/24', 'name': 'en0'}])
        opened.assert_not_called()
        self.assertFalse(cached['hosts'][0]['liveReply'])

    def test_udp_parsers_reject_bad_transactions_and_decode_device_protocols(self):
        packet = query(137, 42)
        self.assertEqual(struct.unpack('!H', packet[:2])[0], 42)
        names = b'\1' + b'FIXTURE-PC'.ljust(15, b' ') + b'\0\0\0'
        nbns = struct.pack('!6H', 42, 0x8400, 0, 1, 0, 0) + b'\0' + struct.pack('!HHIH', 33, 1, 0, len(names)) + names
        self.assertEqual(parse_reply(137, nbns, 42)['names'], ['FIXTURE-PC'])
        self.assertIsNone(parse_reply(137, nbns, 41))
        value = dns_name('_ipp._tcp.local')
        mdns = struct.pack('!6H', 0, 0x8400, 0, 1, 0, 0) + dns_name('_services._dns-sd._udp.local') + struct.pack('!HHIH', 12, 1, 120, len(value)) + value
        self.assertIn('_ipp._tcp.local', parse_reply(5353, mdns, 999)['names'])
        ssdp = b'HTTP/1.1 200 OK\r\nST: urn:fixture:printer\r\nSERVER: fixture\r\nLOCATION: http://external.invalid/private\r\n\r\n'
        parsed = parse_reply(1900, ssdp, 42)
        self.assertEqual(parsed['identity']['server'], 'fixture')
        self.assertNotIn('location', parsed['identity'])
        for data in (b'garbage', nbns[:15], b'\xff' * 30):
            self.assertIsNone(parse_reply(137, data, 42))

    def test_registry_enforces_udp_scope_and_ports_before_socket_access(self):
        tools = NetworkTools()
        with patch('tracegrid.tools.network.registry.udp_discovery') as collect:
            with self.assertRaises(ValueError): tools.execute('udp_discovery', self.request(), '8.8.8.8', [137])
            with self.assertRaises(ValueError): tools.execute('udp_discovery', self.request(udpPorts=[]), '10.0.0.2', [137])
            collect.assert_not_called()

    def test_merge_arp_udp_and_tcp_does_not_turn_udp_port_into_tcp_health_target(self):
        run = {'id': 'fixture', 'operations': [], 'evidence': []}
        observe_hosts(run, 'arp_probe', {'hosts': [{'ip': '10.0.0.2', 'mac': '02:00:00:00:00:02', 'services': [], 'observation': 'ARP cache', 'liveReply': False}]}, 'E1')
        observe_hosts(run, 'udp_discovery', {'hosts': [{'ip': '10.0.0.2', 'services': [{'port': 137, 'protocol': 'udp', 'status': 'open', 'service': 'netbios-ns', 'names': ['FIXTURE-PC']}]}]}, 'E2')
        asset = next(iter(inventory(run).values()))
        self.assertEqual(asset['openPorts'], [])
        self.assertEqual(asset['services'], ['UDP/137 · netbios-ns'])
        self.assertEqual(asset['hostnames'], ['FIXTURE-PC'])
        self.assertEqual(asset['mac'], '02:00:00:00:00:02')
        self.assertEqual(asset['discoveryMethods'], ['arp_probe', 'udp_discovery'])
        observe_hosts(run, 'neighbor_refresh', {'hosts': [{'ip': '10.0.0.2', 'services': []}]}, 'E3')
        self.assertNotIn('待复核', next(iter(inventory(run).values()))['source'])

    def test_scanner_batch_coverage_is_enforced_and_partial_results_survive(self):
        class Tools:
            def execute(self, tool, request, target, ports):
                return {'available': True, 'status': 'partial', 'hosts': [{'ip': str(ipaddress.ip_network(request['scope']).network_address + 1), 'services': []}]}
        result = execute_unit(Tools(), 'nmap_discovery', self.request(), {'target': None, 'ports': [], 'scopes': ['10.0.0.0/25', '10.0.0.128/25']})
        self.assertEqual(len(result['hosts']), 2); self.assertEqual(result['status'], 'partial')
        with self.assertRaises(ValueError): execute_unit(Tools(), 'nmap_discovery', self.request(), {'ports': [], 'scopes': ['8.8.8.0/24']})
        snapshot = evidence_view({'record': {'records': [result]}, 'method': 'nmap_discovery'})
        self.assertEqual(len(snapshot['record']['positiveRecords']), 1)

    def test_large_negative_history_does_not_hide_late_positive_tools_from_model(self):
        evidence = [{'id': f'E{index}', 'method': 'arp_probe', 'record': {'records': [
            {'target': f'10.0.{index // 250}.{index % 250 + 1}', 'status': 'completed', 'hosts': []}], 'hosts': []}} for index in range(500)]
        evidence.append({'id': 'E-late', 'method': 'udp_discovery', 'record': {'target': '10.0.0.9', 'hosts': [{'ip': '10.0.0.9'}]}})
        run = {'status': 'completed', 'request': {'scope': '10.0.0.0/23'}, 'evidence': evidence,
               'operations': [{'title': 'ARP batch', 'output': 'negative-detail' * 3000, 'change': {}} for _ in range(500)]}
        snapshot = task_snapshot(run)
        self.assertEqual(len(snapshot['evidence']), 3)
        self.assertEqual(snapshot['discoveryCoverage'][0]['requestedAddressChecks'], 500)
        self.assertEqual(snapshot['discoveryCoverage'][1]['positiveAddresses'], ['10.0.0.9'])
        self.assertEqual(snapshot['evidence'][-1]['id'], 'E-late')
        self.assertEqual(len(run['operations'][0]['output']), 45000)
        self.assertLess(len(__import__('json').dumps(snapshot)), 150000)

    def test_unavailable_tool_is_recorded_once_without_spawning_per_address_workers(self):
        class Tools:
            def capabilities(self): return [{'id': 'arp_probe', 'available': False, 'reason': 'fixture CAP_NET_RAW unavailable'}]
            def execute(self, tool, request, target=None, ports=None):
                if tool == 'arp_probe': raise AssertionError('Unavailable tool must not be executed')
                return {'available': True, 'status': 'completed', 'target': target, 'ports': [], 'hosts': []}
        with tempfile.TemporaryDirectory() as folder:
            store = RunStore(Path(folder)); runtime = Runtime(store, Assistant(), network_tools=Tools())
            ident = runtime.create({**self.request('10.0.0.0/23'), 'approved': True})['id']
            for _ in range(500):
                run = store.get(ident)
                if run['status'] in ('partial', 'completed', 'failed'): break
                time.sleep(.01)
            records = [item['record'] for item in run['evidence'] if item['method'] == 'arp_probe']
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]['status'], 'skipped')
            self.assertIn('CAP_NET_RAW', records[0]['reason'])

    def test_no_ping_dependency_allows_three_different_discovery_only_hosts(self):
        class Tools:
            def capabilities(self): return []
            def execute(self, tool, request, target=None, ports=None):
                host = {'nmap_discovery': '10.0.0.3', 'arp_probe': '10.0.0.4', 'udp_discovery': '10.0.0.5'}.get(tool)
                hosts = [{'ip': host, 'services': []}] if host and (target == host or tool == 'nmap_discovery' and ipaddress.ip_address(host) in ipaddress.ip_network(request['scope'])) else []
                return {'available': True, 'status': 'completed', 'target': target, 'hosts': hosts, 'reply': False, 'ports': []}
        with tempfile.TemporaryDirectory() as folder:
            store = RunStore(Path(folder)); runtime = Runtime(store, Assistant(), network_tools=Tools())
            ident = runtime.create({**self.request('10.0.0.0/23'), 'approved': True})['id']
            for _ in range(500):
                run = store.get(ident)
                if run['status'] in ('partial', 'completed', 'failed'): break
                time.sleep(.01)
            self.assertNotEqual(run['status'], 'failed', run.get('error'))
            self.assertEqual({asset['ip'] for asset in inventory(run).values()}, {'10.0.0.3', '10.0.0.4', '10.0.0.5'})
            self.assertIn('nmap_discovery', [step['tool'] for step in run['plan']['steps']])


if __name__ == '__main__': unittest.main()
