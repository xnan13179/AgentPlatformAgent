"""Synthetic Windows API errors; no network calls."""
import ctypes
import socket
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from tracegrid.tools.network.arp import arp_probe
from tracegrid.tools.network.windows_icmp import echo, EchoReply
from tracegrid.model.task_snapshot import evidence_view


class Function:
    def __init__(self, callback): self.callback = callback
    def __call__(self, *args): return self.callback(*args)


class ProbeDiagnosticsTests(unittest.TestCase):
    def test_windows_arp_preserves_source_and_no_reply_vs_wrong_source_error(self):
        interface = {'name': 'fixture', 'ip': '10.0.0.1', 'cidr': '10.0.0.0/24'}
        for code, expected in ((67, 'ERROR_BAD_NET_NAME'), (1168, 'ERROR_NOT_FOUND')):
            api = SimpleNamespace(SendARP=Function(lambda *_: code))
            with patch('tracegrid.tools.network.arp.platform.system', return_value='Windows'), patch.object(ctypes, 'WinDLL', return_value=api, create=True):
                record = arp_probe('10.0.0.2', .5, [interface])
            self.assertEqual(record['diagnostic']['errorCode'], code)
            self.assertEqual(record['diagnostic']['errorName'], expected)
            self.assertIn(str(code), record['reason'])
            self.assertEqual(record['sourceIp'], '10.0.0.1')
            self.assertEqual(record['onLinkCidr'], '10.0.0.0/24')
            self.assertEqual(record['hosts'], [])

    def test_icmp_no_reply_preserves_api_unreachable_without_a_fake_echo(self):
        api = SimpleNamespace(IcmpCreateFile=Function(lambda: 42), IcmpCloseHandle=Function(lambda _: 1), IcmpSendEcho=Function(lambda *_: 0))
        with patch.object(ctypes, 'WinDLL', return_value=api, create=True), patch.object(ctypes, 'get_last_error', return_value=11003, create=True):
            record = echo('10.0.0.2', .5)
        self.assertFalse(record['reply'])
        self.assertEqual(record['icmpStatus'], 11003)
        self.assertEqual(record['apiErrorCode'], 11003)
        self.assertIsNone(record['responseAddress'])
        self.assertIn('不可达', record['reason'])

    def test_icmp_unreachable_reply_preserves_reporter_but_is_not_target_alive(self):
        def send(handle, address, data, length, options, buffer, size, timeout):
            reply = EchoReply.from_buffer(buffer); reply.address = int.from_bytes(socket.inet_aton('10.0.0.1'), 'little'); reply.status = 11003
            return 1
        api = SimpleNamespace(IcmpCreateFile=Function(lambda: 42), IcmpCloseHandle=Function(lambda _: 1), IcmpSendEcho=Function(send))
        with patch.object(ctypes, 'WinDLL', return_value=api, create=True): record = echo('10.0.0.2', .5)
        self.assertFalse(record['reply'])
        self.assertEqual(record['icmpStatus'], 11003)
        self.assertEqual(record['responseAddress'], '10.0.0.1')

    def test_model_batch_view_keeps_unreachable_error_counts_without_host_fabrication(self):
        evidence = {'id': 'E1', 'record': {'hosts': [], 'records': [
            {'diagnostic': {'errorCode': 67}, 'hosts': []},
            {'diagnostic': {'errorCode': 67}, 'hosts': []},
            {'icmpStatus': 11003, 'reply': False}, {'diagnostic': {'errorCode': 0}},
            {'diagnostic': 'fixture Nmap driver warning', 'hosts': []}]}}
        view = evidence_view(evidence)
        self.assertEqual(view['record']['probeSummary']['arpErrorCodes'], {'67': 2})
        self.assertEqual(view['record']['probeSummary']['icmpStatuses'], {'11003': 1})
        self.assertEqual(view['record']['positiveRecords'], [])
        self.assertEqual(len(evidence['record']['records']), 5)


if __name__ == '__main__': unittest.main()
