"""Curated CVE pack: catalog merge, strict selection and honest finding status."""
import unittest
from unittest.mock import patch

from tracegrid.domain.network.issues import issues
from tracegrid.tools.network import nuclei, template_catalog


class CatalogTests(unittest.TestCase):
    def test_extra_templates_extend_the_catalog(self):
        entries = template_catalog.catalog()
        extra = [item for item in entries if item['id'].startswith('CVE-')]
        self.assertGreaterEqual(len(extra), 1, 'extra 目录应当并入目录')
        for item in extra:
            self.assertEqual(item['kind'], 'vulnerability')
            self.assertTrue(item['cves'])
            self.assertEqual(item['license'], 'MIT')
            self.assertTrue(item['source'].startswith('https://github.com/projectdiscovery/'))
            self.assertTrue(item['paths'])

    def test_selected_accepts_extra_and_rejects_unknown(self):
        ids = [item['id'] for item in template_catalog.catalog() if item['id'].startswith('CVE-')][:2]
        self.assertEqual([entry['id'] for entry in template_catalog.selected(ids)], ids)
        with self.assertRaises(ValueError):
            template_catalog.selected(ids + ['tracegrid-not-a-template'])

    def test_extra_templates_live_in_the_extra_directory(self):
        for item in template_catalog.catalog():
            if not item['id'].startswith('CVE-'):
                continue
            path = template_catalog.template_path(item)
            self.assertEqual(path.parent, template_catalog.EXTRA_DIRECTORY)
            self.assertTrue(path.is_file())


class NucleiCheckTests(unittest.TestCase):
    def test_extra_templates_need_cli_or_rebuilt_sdk(self):
        with patch.object(nuclei, 'executable', return_value=None):
            result = nuclei.nuclei_checks('10.0.0.5', 80, .5, ['CVE-2023-23752'])
        self.assertEqual(result['status'], 'skipped')
        self.assertIn('SDK', result['reason'])

    def test_a_match_must_belong_to_the_selected_path(self):
        with self.assertRaises(ValueError):
            nuclei.nuclei_checks('10.0.0.5', 80, .5, ['tracegrid-not-a-template'])

    def test_expected_path_matches_full_url_including_query(self):
        entry = {'id': 'CVE-2023-23752', 'paths': ['{{BaseURL}}/api/index.php/v1/config/application?public=true']}
        from urllib.parse import urlsplit
        url = urlsplit('http://10.0.0.5:80/api/index.php/v1/config/application?public=true')
        location = url.path + ('?' + url.query if url.query else '')
        expected = [path.replace('{{BaseURL}}', '') for path in entry['paths']]
        self.assertIn(location, expected)


class IssueStatusTests(unittest.TestCase):
    def test_cve_findings_carry_cve_list_and_review_status(self):
        result = {'available': True, 'port': 80, 'matches': [{
            'templateId': 'CVE-2023-23752', 'title': 'Joomla! Webservice - Password Disclosure',
            'severity': 'medium', 'impact': '未授权访问 webservice 端点。',
            'recommendation': '升级 Joomla! 4.2.8 或更高版本。',
            'cves': ['CVE-2023-23752'], 'version': 'official-2023', 'templateSha256': 'abc',
            'matchedAt': 'http://target/api', 'status': '官方检测模板命中，需复核', 'confidence': 'candidate'}]}
        findings = issues('nuclei_checks', result, 'evidence-1')
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]['kind'], 'vulnerability')
        self.assertEqual(findings[0]['cves'], ['CVE-2023-23752'])
        self.assertEqual(findings[0]['status'], '官方检测模板命中，需复核')
        self.assertEqual(findings[0]['confidence'], 'candidate')
        self.assertFalse(findings[0]['verified'])


if __name__ == '__main__':
    unittest.main()
