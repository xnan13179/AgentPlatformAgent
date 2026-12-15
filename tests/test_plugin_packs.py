"""YAML plugin packs: strict validation, fail-closed loading and risk overrides."""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tracegrid.domain import plugins
from tracegrid.domain.network.review import review_service
from tracegrid.tools.network import app_exposure


def write_plugin(directory, name, body):
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(body, encoding='utf-8')
    return path


PLUGIN = """\
id: corp-baseline
name: 企业基线
version: 1.2.0
enabled: true
rules:
  - id: corp-metrics-exposed
    app: Corp App
    title: 企业监控端点暴露
    severity: medium
    category: 自定义只读规则
    method: GET
    paths:
      - /internal/status
    bodyPatterns:
      - '"service_status"\\s*:'
    impact: 内部状态接口可见。
    recommendation: 限制访问来源。
riskProfile:
  id: corp-risk
  name: 企业分级
  version: 2.0
  severityOverrides:
    - match:
        category: 自定义只读规则
      severity: high
  priority:
    high: 3
"""


class PluginPackTests(unittest.TestCase):
    def test_valid_pack_loads_rules_and_one_profile(self):
        with TemporaryDirectory() as tmp:
            write_plugin(Path(tmp), 'corp.yaml', PLUGIN)
            loaded = plugins.load_plugins(tmp)
            self.assertEqual([item['id'] for item in loaded['plugins']], ['corp-baseline'])
            self.assertEqual(loaded['plugins'][0]['version'], '1.2.0')
            self.assertTrue(loaded['plugins'][0]['sha256'])
            self.assertEqual([rule['id'] for rule in loaded['rules']], ['corp-metrics-exposed'])
            self.assertEqual(loaded['rules'][0]['pluginId'], 'corp-baseline')
            self.assertEqual(loaded['errors'], [])
            profile = plugins.active_risk_profile(tmp)
            self.assertEqual(profile['id'], 'corp-risk')
            self.assertEqual(profile['version'], '2.0')

    def test_disabled_pack_is_listed_but_not_applied(self):
        with TemporaryDirectory() as tmp:
            write_plugin(Path(tmp), 'off.yaml', PLUGIN.replace('enabled: true', 'enabled: false'))
            loaded = plugins.load_plugins(tmp)
            self.assertEqual(loaded['plugins'][0]['enabled'], False)
            self.assertEqual(loaded['rules'], [])
            self.assertEqual(loaded['riskProfiles'], [])

    def test_broken_yaml_is_reported_and_skipped(self):
        with TemporaryDirectory() as tmp:
            write_plugin(Path(tmp), 'bad.yaml', 'id: [unclosed\n  - broken')
            loaded = plugins.load_plugins(tmp)
            self.assertEqual(loaded['rules'], [])
            self.assertEqual(len(loaded['errors']), 1)
            self.assertIn('YAML 解析失败', loaded['errors'][0]['error'])

    def test_invalid_content_fails_the_whole_pack(self):
        invalid_variants = (
            ('method: GET', 'method: POST'),
            ('severity: medium', 'severity: ultra'),
            ('- /internal/status', '- internal/status'),
            ('- \'"service_status"\\s*:\'', "- '[unterminated'"),
            ('enabled: true', 'enabled: "true"'),
        )
        for original, broken in invalid_variants:
            with TemporaryDirectory() as tmp, self.subTest(broken=broken):
                write_plugin(Path(tmp), 'x.yaml', PLUGIN.replace(original, broken))
                loaded = plugins.load_plugins(tmp)
                self.assertEqual(loaded['rules'], [], broken)
                self.assertEqual(len(loaded['errors']), 1, broken)

    def test_duplicate_rule_id_across_packs_is_rejected(self):
        with TemporaryDirectory() as tmp:
            write_plugin(Path(tmp), 'a.yaml', PLUGIN)
            second = PLUGIN.replace('id: corp-baseline', 'id: corp-second').replace(
                'riskProfile:', 'riskProfile2:').replace('id: corp-risk', 'id: corp-risk-x')
            write_plugin(Path(tmp), 'b.yaml', second)
            loaded = plugins.load_plugins(tmp)
            sources = {item['source'] for item in loaded['errors']}
            self.assertEqual(sources, {'b.yaml'})

    def test_two_risk_profiles_fail_closed(self):
        with TemporaryDirectory() as tmp:
            write_plugin(Path(tmp), 'a.yaml', PLUGIN)
            second = (PLUGIN.replace('id: corp-baseline', 'id: corp-alt')
                      .replace('id: corp-risk', 'id: corp-risk-alt')
                      .replace('id: corp-metrics-exposed', 'id: corp-alt-metrics-exposed'))
            write_plugin(Path(tmp), 'b.yaml', second)
            self.assertIsNone(plugins.active_risk_profile(tmp))

    def test_apply_risk_keeps_original_severity_and_records_model(self):
        profile = {'id': 'corp-risk', 'version': '2.0', 'severityOverrides': [
            {'match': {'category': '自定义只读规则'}, 'severity': 'high'}]}
        findings = [{'id': 'x', 'severity': 'medium', 'category': '自定义只读规则'},
                    {'id': 'y', 'severity': 'low', 'category': '服务配置'}]
        result = plugins.apply_risk(findings, profile)
        self.assertEqual(result[0]['severity'], 'high')
        self.assertEqual(result[0]['originalSeverity'], 'medium')
        self.assertEqual(result[0]['riskModel'], 'corp-risk@2.0')
        self.assertEqual(result[1]['severity'], 'low')
        self.assertNotIn('riskModel', result[1])

    def test_app_exposure_catalog_includes_plugin_rules(self):
        with TemporaryDirectory() as tmp:
            write_plugin(Path(tmp), 'corp.yaml', PLUGIN)
            with patch.object(plugins, 'PLUGIN_ROOT', Path(tmp)):
                rules = {rule['id']: rule for rule in app_exposure.all_rules()}
                self.assertIn('corp-metrics-exposed', rules)
                self.assertEqual(rules['corp-metrics-exposed']['pluginId'], 'corp-baseline')
                catalog = {item['id']: item for item in app_exposure.catalog()}
                self.assertEqual(catalog['corp-metrics-exposed'].get('plugin'), 'corp-baseline')

    def test_review_service_applies_risk_profile_to_findings(self):
        with TemporaryDirectory() as tmp:
            write_plugin(Path(tmp), 'corp.yaml', PLUGIN)
            with patch.object(plugins, 'PLUGIN_ROOT', Path(tmp)):
                result = {'available': True, 'port': 8080, 'reason': '自定义规则命中',
                          'matches': [{'templateId': 'corp-metrics-exposed', 'title': '企业监控端点暴露',
                                       'app': 'Corp App', 'matchedAt': '/internal/status', 'httpStatus': 200,
                                       'severity': 'medium', 'category': '自定义只读规则',
                                       'impact': '内部状态接口可见。', 'recommendation': '限制访问来源。'}]}
                check = review_service('app_exposure_audit', result, 'evidence-1')
                self.assertTrue(check['findings'])
                finding = check['findings'][0]
                self.assertEqual(finding['severity'], 'high')
                self.assertEqual(finding['originalSeverity'], 'medium')
                self.assertEqual(finding['riskModel'], 'corp-risk@2.0')
                self.assertEqual(check['riskModel'], 'corp-risk@2.0')


if __name__ == '__main__':
    unittest.main()
