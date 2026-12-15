"""Local YAML plugin packs: declarative read-only exposure rules and risk profiles.

Plugins are plain files under ``config/plugins``. They are never downloaded,
never executed, and cannot contain commands or scripts. A pack that fails
validation is skipped as a whole and reported; partial input is never used.

Two optional sections are supported:

``rules``
    Read-only HTTP GET/HEAD exposure checks. The shape mirrors the built-in
    ``app_exposure_audit`` rules, so the same matcher and Soft-404 suppression
    apply.

``riskProfile``
    Severity overrides for findings produced by this agent. Overrides are
    applied to the derived finding only; the original evidence is unchanged
    and the pre-override severity is retained in ``originalSeverity``.
"""
import hashlib
import re
from pathlib import Path

try:  # PyYAML is the only added dependency; absence fails closed, never guesses.
    import yaml
except ImportError:  # pragma: no cover - exercised only on incomplete installs
    yaml = None

PLUGIN_ROOT = Path(__file__).resolve().parents[2] / 'config' / 'plugins'
MAX_BYTES = 64 * 1024
MAX_RULES = 200
MAX_OVERRIDES = 100
ID = re.compile(r'^[a-z0-9][a-z0-9._-]{1,63}$')
SEVERITIES = ('low', 'medium', 'high', 'critical')
MATCH_FIELDS = ('id', 'issueKey', 'category', 'tool', 'title')


def _text(value, limit):
    return value.strip()[:limit] if isinstance(value, str) else ''


def _read(path):
    raw = path.read_bytes()
    if len(raw) > MAX_BYTES:
        raise ValueError('插件文件超过 64 KiB 上限')
    if yaml is None:
        raise ValueError('当前环境未安装 PyYAML，无法读取 YAML 插件')
    try:
        document = yaml.safe_load(raw.decode('utf-8'))
    except (UnicodeDecodeError, yaml.YAMLError) as error:
        raise ValueError('YAML 解析失败：' + str(error).splitlines()[0][:160]) from None
    if not isinstance(document, dict):
        raise ValueError('插件顶层必须是映射')
    return document, hashlib.sha256(raw).hexdigest()


def _rule(item):
    if not isinstance(item, dict):
        raise ValueError('rules 的每一项必须是映射')
    ident = _text(item.get('id'), 80)
    if not ID.fullmatch(ident):
        raise ValueError('规则 id 无效')
    method = str(item.get('method', 'GET')).upper()
    if method not in ('GET', 'HEAD'):
        raise ValueError('规则 method 只允许 GET/HEAD')
    severity = str(item.get('severity', 'medium')).lower()
    if severity not in SEVERITIES:
        raise ValueError('规则 severity 无效')
    paths = item.get('paths')
    patterns = item.get('bodyPatterns')
    if not isinstance(paths, list) or not 1 <= len(paths) <= 8:
        raise ValueError('规则 paths 必须为 1–8 项列表')
    for path in paths:
        if not isinstance(path, str) or not path.startswith('/') or len(path) > 200 or '\n' in path:
            raise ValueError('规则 path 必须是站内路径')
    if not isinstance(patterns, list) or not 1 <= len(patterns) <= 6:
        raise ValueError('规则 bodyPatterns 必须为 1–6 项列表')
    for pattern in patterns:
        if not isinstance(pattern, str) or not 1 <= len(pattern) <= 200:
            raise ValueError('规则 bodyPatterns 必须是正则字符串')
        try:
            re.compile(pattern)
        except re.error:
            raise ValueError('规则 bodyPatterns 含无效正则') from None
    return {
        'id': ident,
        'app': _text(item.get('app'), 60) or 'Custom',
        'title': _text(item.get('title'), 140) or ident,
        'severity': severity,
        'category': _text(item.get('category'), 60) or '自定义只读规则',
        'method': method,
        'paths': tuple(paths[:8]),
        'bodyPatterns': tuple(patterns[:6]),
        'impact': _text(item.get('impact'), 300) or '命中自定义只读暴露特征，需结合资产用途复核。',
        'recommendation': _text(item.get('recommendation'), 300) or '限制目标路径的访问来源并核查配置。',
        'custom': True,
    }


def _risk_profile(item, plugin):
    if not isinstance(item, dict):
        raise ValueError('riskProfile 必须是映射')
    ident = _text(item.get('id'), 80)
    if not ID.fullmatch(ident):
        raise ValueError('riskProfile id 无效')
    overrides = item.get('severityOverrides', [])
    if not isinstance(overrides, list) or len(overrides) > MAX_OVERRIDES:
        raise ValueError('severityOverrides 必须是不超过 100 项的列表')
    clean = []
    for entry in overrides:
        if not isinstance(entry, dict):
            raise ValueError('severityOverrides 的每一项必须是映射')
        match = entry.get('match')
        if not isinstance(match, dict) or not match or any(key not in MATCH_FIELDS for key in match):
            raise ValueError('severityOverrides.match 只支持 ' + '/'.join(MATCH_FIELDS))
        if any(not isinstance(value, str) or not value for value in match.values()):
            raise ValueError('severityOverrides.match 的值必须是非空字符串')
        severity = str(entry.get('severity', '')).lower()
        if severity not in SEVERITIES:
            raise ValueError('severityOverrides.severity 无效')
        clean.append({'match': dict(match), 'severity': severity})
    priority = item.get('priority', {})
    if not isinstance(priority, dict) or any(key not in SEVERITIES for key in priority) or any(
            type(value) is not int for value in priority.values()):
        raise ValueError('priority 只能使用 low/medium/high/critical 与整数')
    return {'id': ident, 'name': _text(item.get('name'), 80) or ident,
            'version': _text(item.get('version'), 20) or (
                str(item['version']) if isinstance(item.get('version'), (int, float)) else '0'),
            'pluginId': plugin['id'],
            'severityOverrides': clean, 'priority': dict(priority)}


def load_plugins(root=None):
    """Load and validate all local plugin packs. Never raises for bad input."""
    root = Path(root) if root is not None else PLUGIN_ROOT
    plugins, rules, profiles, errors = [], [], [], []
    if not root.is_dir():
        return {'plugins': plugins, 'rules': rules, 'riskProfiles': profiles, 'errors': errors}
    files = sorted(set(root.glob('*.yaml')) | set(root.glob('*/plugin.yaml')))
    seen_rules, seen_plugins, seen_profiles = set(), set(), set()
    for path in files:
        try:
            source = str(path.relative_to(root)).replace('\\', '/')
            document, digest = _read(path)
            ident = _text(document.get('id'), 80)
            if not ID.fullmatch(ident):
                raise ValueError('插件 id 无效')
            if ident in seen_plugins:
                raise ValueError('插件 id 重复')
            version = _text(document.get('version'), 20) or (
                str(document['version']) if isinstance(document.get('version'), (int, float)) else '0')
            enabled = document.get('enabled', True)
            if type(enabled) is not bool:
                raise ValueError('enabled 必须是布尔值')
            raw_rules = document.get('rules', [])
            if not isinstance(raw_rules, list) or len(raw_rules) > MAX_RULES:
                raise ValueError('rules 必须是不超过 200 项的列表')
            packed_rules = []
            for raw_rule in raw_rules:
                rule = _rule(raw_rule)
                if rule['id'] in seen_rules or any(r['id'] == rule['id'] for r in packed_rules):
                    raise ValueError('规则 id 重复：' + rule['id'])
                rule['pluginId'] = ident
                rule['pluginVersion'] = version
                packed_rules.append(rule)
            profile = None
            if document.get('riskProfile') is not None:
                profile = _risk_profile(document['riskProfile'], {'id': ident})
                if profile['id'] in seen_profiles:
                    raise ValueError('riskProfile id 重复')
            seen_plugins.add(ident)
            meta = {'id': ident, 'name': _text(document.get('name'), 80) or ident,
                    'version': version, 'enabled': enabled, 'source': source,
                    'sha256': digest[:16], 'rules': len(packed_rules),
                    'riskProfile': profile['id'] if profile else ''}
            plugins.append(meta)
            if not enabled:
                continue
            seen_rules.update(rule['id'] for rule in packed_rules)
            rules.extend(packed_rules)
            if profile:
                seen_profiles.add(profile['id'])
                profiles.append(profile)
        except (OSError, ValueError) as error:
            errors.append({'source': str(path.name), 'error': str(error)})
    return {'plugins': plugins, 'rules': rules, 'riskProfiles': profiles, 'errors': errors}


def active_risk_profile(root=None):
    """Return the single enabled risk profile, or None. Multiple profiles fail closed."""
    loaded = load_plugins(root)
    profiles = loaded['riskProfiles']
    if len(profiles) > 1:
        return None
    return profiles[0] if profiles else None


def apply_risk(findings, profile):
    """Apply severity overrides to derived findings; keep the original severity."""
    if not profile:
        return findings
    overrides = profile.get('severityOverrides') or []
    if not overrides:
        return findings
    result = []
    for finding in findings:
        item = dict(finding)
        for override in overrides:
            match = override.get('match') or {}
            if all(str(item.get(key, '')) == value for key, value in match.items()):
                if 'originalSeverity' not in item:
                    item['originalSeverity'] = item.get('severity')
                item['severity'] = override['severity']
                item['riskModel'] = f"{profile['id']}@{profile.get('version', '')}"
                break
        result.append(item)
    return result
