import ipaddress
import struct
import socket
import tempfile
import time
import unittest
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree as ET
from tracegrid.tools.network.local_discovery import eligible_interfaces, local_discovery, mdns_query
from tracegrid.tools.network.ws_discovery import probe, parse_reply
from tracegrid.tools.network.dns_inventory import cache_hosts, ptr_query, parse_ptr, dns_ptr
from tracegrid.tools.network.udp_discovery import dns_name, read_name, udp_discovery
from tracegrid.tools.network.host_probes import host_probes, available
from tracegrid.application.network_projection import inventory, observe_hosts
from tracegrid.application.network_execution import execute_unit
from tracegrid.application.runtime import Runtime
from tracegrid.domain.network.plan import default_plan
from tracegrid.storage.runs import RunStore
from test_network import Assistant


class DeviceDiscoveryTests(unittest.TestCase):
    def test_multicast_only_when_entire_actual_link_is_approved(self):
        interfaces = [{'name': 'fixture', 'ip': '10.1.2.3', 'cidr': '10.1.0.0/16'}]
        self.assertEqual(eligible_interfaces('10.1.2.0/24', interfaces), [])
        self.assertEqual(eligible_interfaces('10.1.2.3/32', interfaces), [])
        self.assertEqual(eligible_interfaces('10.1.0.0/16', interfaces), interfaces)
        with patch('tracegrid.tools.network.local_discovery.socket.socket') as channel:
            self.assertEqual(local_discovery('10.1.2.3/32', interfaces, [3702])['status'], 'skipped')
            channel.assert_not_called()

    def test_mdns_queries_common_device_services_with_unicast_response_flag(self):
        data = mdns_query()
        self.assertEqual(struct.unpack('!6H', data[:12]), (0, 0, 9, 0, 0, 0))
        offset, names = 12, []
        for _ in range(9):
            name, offset = read_name(data, offset); names.append(name)
            self.assertEqual(struct.unpack('!HH', data[offset:offset + 4]), (12, 0x8001)); offset += 4
        self.assertIn('_workstation._tcp.local', names)
        self.assertIn('_ipp._tcp.local', names)

    def test_multicast_binds_real_interface_ttl_one_and_rejects_foreign_replies(self):
        packet = b'HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nUSN: uuid:fixture\r\n\r\n'
        class Channel:
            def __init__(self):
                self.options, self.sent, self.peers = [], [], [('10.2.0.5', 49152), ('10.1.0.5', 49152)]
            def setsockopt(self, *args): self.options.append(args)
            def bind(self, address): self.bound = address
            def setblocking(self, *_): pass
            def sendto(self, data, address): self.sent.append((data, address))
            def recvfrom(self, *_): return packet, self.peers.pop(0)
            def close(self): pass
        channel = Channel()
        key = SimpleNamespace(fileobj=channel, data=(1900, 42))
        class Selector:
            def __enter__(self): self.keys = {}; return self
            def __exit__(self, *_): pass
            def register(self, *_): self.keys = {1: key}
            def unregister(self, *_): self.keys = {}
            def get_map(self): return self.keys
            def select(self, *_): return [(key, 1)] if channel.peers else []
        with patch('tracegrid.tools.network.local_discovery.socket.socket', return_value=channel), patch('tracegrid.tools.network.local_discovery.selectors.DefaultSelector', Selector):
            result = local_discovery('10.1.0.0/24', [{'name': 'fixture', 'ip': '10.1.0.3', 'cidr': '10.1.0.0/24'}], [1900], duration=.01)
        self.assertEqual(channel.bound, ('10.1.0.3', 0))
        self.assertIn((socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton('10.1.0.3')), channel.options)
        self.assertIn((socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1), channel.options)
        self.assertEqual(channel.sent[0][1], ('239.255.255.250', 1900))
        self.assertEqual([host['ip'] for host in result['hosts']], ['10.1.0.5'])
        self.assertEqual(result['interfaces'][0]['rejected'], 1)

    def test_wsd_correlates_probe_matches_and_keeps_announced_addresses_unverified(self):
        ident = 'urn:uuid:fixture'
        for legacy in (False, True):
            root = ET.fromstring(probe(ident, legacy))
            self.assertTrue(any(item.text == ident for item in root.iter()))
        namespace = 'http://schemas.xmlsoap.org/ws/2005/04/discovery'
        data = (f'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="{namespace}">'
                f'<s:Header><a:RelatesTo>{ident}</a:RelatesTo></s:Header><s:Body><d:ProbeMatches><d:ProbeMatch>'
                '<d:Types>dn:NetworkVideoTransmitter</d:Types><d:Scopes>onvif://name/fixture%20camera</d:Scopes>'
                '<d:XAddrs>http://10.0.0.5/device http://8.8.8.8/never-fetch</d:XAddrs>'
                '</d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>').encode()
        value = parse_reply(data, {ident})
        self.assertEqual(value['announcedAddresses'], ['10.0.0.5', '8.8.8.8'])
        self.assertEqual(value['scopes'], ['onvif://name/fixture camera'])
        self.assertIsNone(parse_reply(data, {'different-query'}))
        self.assertIsNone(parse_reply(b'<!DOCTYPE x>' + data, {ident}))

    def test_dns_cache_filters_scope_and_record_type_without_live_claim(self):
        rows = [{'Entry': 'fixture.local', 'Data': '10.0.0.5', 'Type': 1},
                {'Entry': 'external.invalid', 'Data': '8.8.8.8', 'Type': 1},
                {'Entry': 'bad.local', 'Data': '10.0.0.6', 'Type': 12},
                {'Entry': 'alias.local', 'Data': 'not-an-address', 'Type': 1}]
        hosts = cache_hosts('10.0.0.0/24', rows)
        self.assertEqual([host['ip'] for host in hosts], ['10.0.0.5'])
        run = {'id': 'fixture', 'operations': [], 'evidence': []}
        observe_hosts(run, 'dns_cache', {'hosts': hosts}, 'E1')
        asset = next(iter(inventory(run).values()))
        self.assertEqual(asset['observationState'], 'candidate')
        self.assertFalse(any(op['change'].get('link') for op in run['operations']))

    def test_ptr_checks_question_transaction_owner_and_bounded_records(self):
        target, ident = '10.0.0.5', 42
        question = ptr_query(target, ident)[12:]
        name = dns_name('fixture.lan')
        data = struct.pack('!6H', ident, 0x8180, 1, 1, 0, 0) + question + b'\xc0\x0c' + struct.pack('!HHIH', 12, 1, 60, len(name)) + name
        self.assertEqual(parse_ptr(data, target, ident)['names'], ['fixture.lan'])
        self.assertIsNone(parse_ptr(data, '10.0.0.6', ident))
        self.assertIsNone(parse_ptr(data, target, ident + 1))
        self.assertIsNone(parse_ptr(data[:-1], target, ident))
        self.assertIsNone(parse_ptr(data[:12] + b'\xc0\x0c' + data[14:], target, ident))
        negative = struct.pack('!6H', ident, 0x8183, 1, 0, 0, 0) + question
        self.assertEqual(parse_ptr(negative, target, ident), {'rcode': 3, 'names': []})
        with patch('tracegrid.tools.network.dns_inventory.socket.socket') as channel:
            self.assertEqual(dns_ptr(target, [], 1)['status'], 'skipped')
            channel.assert_not_called()

    def test_positive_probe_upgrades_candidate_and_late_dns_cannot_downgrade(self):
        run = {'id': 'fixture', 'operations': [], 'evidence': []}
        observe_hosts(run, 'dns_ptr', {'hosts': [{'ip': '10.0.0.5', 'names': ['fixture.lan']}]}, 'E1')
        observe_hosts(run, 'local_discovery', {'hosts': [{'ip': '10.0.0.5', 'services': [{'protocol': 'udp', 'port': 3702, 'status': 'open', 'service': 'ws-discovery'}]}]}, 'E2')
        observe_hosts(run, 'dns_cache', {'hosts': [{'ip': '10.0.0.5', 'names': ['alias.lan']}]}, 'E3')
        asset = inventory(run)['asset-10-0-0-5']
        self.assertEqual(asset['observationState'], 'responded')
        self.assertIn('有效协议回复', asset['source'])
        self.assertEqual(asset['openPorts'], [])
        self.assertEqual(asset['hostnames'], ['fixture.lan', 'alias.lan'])

    def test_udp_accepts_ssdp_ephemeral_peer_port_but_rejects_foreign_ip(self):
        packet = b'HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nUSN: uuid:fixture\r\n\r\n'
        channel = type('Channel', (), {'setblocking': lambda *_: None, 'sendto': lambda *_: None, 'close': lambda *_: None,
             'recvfrom': lambda *_: (packet, ('10.0.0.5', 49152))})()
        key = type('Key', (), {'fileobj': channel, 'data': (1900, 42)})()
        class Selector:
            def __enter__(self): self.keys = {}; return self
            def __exit__(self, *_): pass
            def register(self, *_): self.keys = {1: key}
            def unregister(self, *_): self.keys = {}
            def get_map(self): return self.keys
            def select(self, *_): return [(key, 1)]
        with patch('tracegrid.tools.network.udp_discovery.socket.socket', return_value=channel), patch('tracegrid.tools.network.udp_discovery.selectors.DefaultSelector', Selector):
            result = udp_discovery('10.0.0.5', [1900], .1)
            self.assertEqual(result['hosts'][0]['ip'], '10.0.0.5')
            self.assertEqual(result['ports'][0]['peerPort'], 49152)
            channel.recvfrom = lambda *_: (packet, ('10.0.0.6', 49152))
            self.assertEqual(udp_discovery('10.0.0.5', [1900], .1)['hosts'], [])

    def test_raw_nmap_unavailable_never_runs_process(self):
        with patch('tracegrid.tools.network.host_probes.available', return_value=(False, 'fixture missing privilege')), patch('tracegrid.tools.network.host_probes.subprocess.run') as runner:
            self.assertEqual(host_probes('10.0.0.0/24', [80], [3702], .5)['status'], 'skipped')
            runner.assert_not_called()
        api = SimpleNamespace(shell32=SimpleNamespace(IsUserAnAdmin=lambda: 0))
        with patch('tracegrid.tools.network.host_probes.executable', return_value='fixture'), patch('tracegrid.tools.network.host_probes.platform.system', return_value='Windows'), patch('tracegrid.tools.network.host_probes.ctypes.windll', api, create=True):
            self.assertFalse(available()[0])

    def test_raw_nmap_uses_fixed_multi_probe_arguments_and_filters_scope(self):
        def run(args, **kwargs):
            self.assertNotIn('shell', kwargs)
            self.assertIn('-sn', args); self.assertIn('-PE', args); self.assertIn('-PP', args); self.assertIn('-PM', args)
            self.assertIn('-PS80,443', args); self.assertIn('-PA80,443', args); self.assertIn('-PU3702', args)
            self.assertNotIn('-Pn', args); self.assertNotIn('--script', args)
            Path(args[args.index('-oX') + 1]).write_text('<nmaprun><host><status state="up" reason="reset"/><address addr="10.0.0.5" addrtype="ipv4"/></host><host><status state="up" reason="syn-ack"/><address addr="8.8.8.8" addrtype="ipv4"/></host><host><status state="up" reason="user-set"/><address addr="10.0.0.6" addrtype="ipv4"/></host></nmaprun>')
            return SimpleNamespace(returncode=0, stderr=b'')
        with patch('tracegrid.tools.network.host_probes.available', return_value=(True, '')), patch('tracegrid.tools.network.host_probes.executable', return_value='fixture'), patch('tracegrid.tools.network.host_probes.subprocess.run', side_effect=run):
            self.assertEqual([host['ip'] for host in host_probes('10.0.0.0/24', [80, 443], [3702], .5)['hosts']], ['10.0.0.5'])

    def test_dns_and_multicast_are_independent_of_all_failed_pings_and_dns_gets_no_health_claim(self):
        class Tools:
            def capabilities(self): return []
            def execute(self, tool, request, target=None, ports=None):
                hosts = []
                if tool == 'local_discovery': hosts = [{'ip': '10.0.0.2', 'services': [{'port': 3702, 'protocol': 'udp', 'status': 'open'}]}]
                if tool == 'dns_ptr' and target == '10.0.0.3': hosts = [{'ip': target, 'names': ['fixture.lan']}]
                return {'available': True, 'status': 'completed', 'target': target, 'hosts': hosts, 'ports': [], 'reply': False}
        with tempfile.TemporaryDirectory() as folder:
            store = RunStore(Path(folder)); runtime = Runtime(store, Assistant(), network_tools=Tools())
            ident = runtime.create({'requestId': 'fixture', 'scope': '10.0.0.0/29', 'mode': 'network', 'ports': [80], 'approved': True})['id']
            runtime.workers[ident].join(5)
            run = store.get(ident)
            self.assertNotEqual(run['status'], 'failed', run.get('error'))
            assets = inventory(run)
            self.assertEqual(assets['asset-10-0-0-2']['observationState'], 'responded')
            self.assertEqual(assets['asset-10-0-0-3']['observationState'], 'candidate')
            self.assertFalse(any(op.get('assessment', {}).get('nodeId') == 'asset-10-0-0-3' for op in run['operations']))
            batch = execute_unit(Tools(), 'dns_ptr', run['request'], {'target': None, 'ports': [], 'targets': ['10.0.0.3']})
            self.assertEqual(batch['hosts'][0]['names'], ['fixture.lan'])


if __name__ == '__main__': unittest.main()
