import unittest
from unittest.mock import patch

from tracegrid.tools.network.web_audit import _script_audit


class Response:
    status = 200

    def __init__(self, body):
        self.body = body

    def getheader(self, name, default=''):
        return 'application/javascript' if name.lower() == 'content-type' else default

    def read1(self, size):
        result, self.body = self.body[:size], self.body[size:]
        return result


class Connection:
    def __init__(self, body):
        self.response = Response(body)
        self.requested_path = None

    def request(self, method, path, headers):
        self.requested_path = path

    def getresponse(self):
        return self.response

    def close(self):
        pass


class WebScriptAuditTests(unittest.TestCase):
    def test_only_fetches_same_origin_scripts_and_redacts_match_values(self):
        secret = 'AKIA' + 'A' * 16
        connection = Connection(('window.apiKey = "' + secret + '";').encode())
        with patch('tracegrid.tools.network.web_audit.http_connection', return_value=connection) as connect:
            records = _script_audit('203.0.113.4', 443, 'example.test', True,
                                    b'<script src="/assets/app.js?signature=private"></script>'
                                    b'<script src="https://outside.test/app.js"></script>'
                                    b'<script src="https://example.test:444/other.js"></script>', 2)

        self.assertEqual(connect.call_count, 1)
        connect.assert_called_once_with('203.0.113.4', 443, 2, True, 'example.test', verify=False)
        self.assertEqual(connection.requested_path, '/assets/app.js?signature=private')
        self.assertEqual(records[0]['matchedTypes'], {'aws-access-key-id': 1})
        self.assertNotIn(secret, repr(records))
        self.assertNotIn('signature=private', repr(records))

    def test_prismx_secret_rule_families_keep_only_match_types(self):
        secret = 'LTAI' + 'A' * 20
        connection = Connection(('const client_secret = "' + secret + '";').encode())
        with patch('tracegrid.tools.network.web_audit.http_connection', return_value=connection):
            records = _script_audit('203.0.113.4', 443, 'example.test', True,
                                    b'<script src="/assets/app.js"></script>', 2)

        self.assertEqual(records[0]['matchedTypes'], {'aliyun-access-key-id': 1, 'credential-assignment': 1})
        self.assertNotIn(secret, repr(records))


if __name__ == '__main__':
    unittest.main()
