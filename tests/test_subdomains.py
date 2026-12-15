import unittest
from unittest.mock import patch

from tracegrid.tools.network import subdomains


class PassiveSubdomainTests(unittest.TestCase):
    def test_queries_sources_independently_and_marks_resolved_names_as_candidates(self):
        answers = {
            'crt.sh': ['www.example.test', '*.admin.example.test', 'other.test'],
            'AlienVault OTX': ['api.example.test'],
            'HackerTarget': ['www.example.test'],
            'RapidDNS': ['mail.example.test'],
            'Anubis': ['www.example.test'],
            'ThreatMiner': ['api.example.test'],
            'Wayback Machine': ['old.example.test'],
        }

        def resolve(name, *_args):
            if name == 'mail.example.test':
                raise OSError('no A record')
            return [(None, None, None, None, ('192.0.2.8', 0))]

        with patch.dict(subdomains._SOURCES, {name: (lambda _domain, _timeout, name=name: answers[name])
                                               for name in answers}, clear=True), \
                patch.object(subdomains.socket, 'getaddrinfo', side_effect=resolve):
            result = subdomains.discover('example.test')

        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['namesFound'], 5)
        self.assertEqual(result['resolvedNames'], 4)
        self.assertTrue(all(item['candidate'] for item in result['hosts']))
        self.assertEqual(next(item for item in result['hosts'] if item['names'] == ['www.example.test'])['sources'],
                         ['Anubis', 'HackerTarget', 'crt.sh'])

    def test_rejects_non_domain_input(self):
        result = subdomains.discover('https://example.test/path')
        self.assertEqual(result['status'], 'skipped')
        self.assertEqual(result['hosts'], [])


if __name__ == '__main__':
    unittest.main()
