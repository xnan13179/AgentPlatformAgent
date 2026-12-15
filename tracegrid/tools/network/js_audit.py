"""Native bounded same-origin JS sensitive-pattern & API endpoint discovery.

Covers 29 sensitive credential/token/webhook pattern categories plus same-origin depth-2
JavaScript crawling and API/management route extraction. Matched secret values are never
stored or returned; only pattern types, script paths, counts, and digests are retained.
"""
import hashlib
import http.client
from html.parser import HTMLParser
import re
import time
from urllib.parse import urljoin, urlsplit
from .services import http_connection

MAX_SCRIPTS = 16
MAX_SCRIPT_BODY = 393216
MAX_ENDPOINTS = 40

JS_SENSITIVE_RULES = {
    'id_card': ('二代身份证号特征', re.compile(r'\b([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9Xx])\b')),
    'secret_key': ('疑似 Secret 配置赋值', re.compile(r'(?i)\b(?:client_|app_?|wx_?)?secret\s*[:=]\s*["\'][^"\'\s]{6,}["\']')),
    'jwt_token': ('JWT 令牌', re.compile(r'\beyJ[A-Za-z0-9_/+=-]{10,}\.[A-Za-z0-9_/+=-]{15,}\.[A-Za-z0-9_/+=-]{10,}\b')),
    'aliyun_ak_id': ('阿里云 AccessKey ID', re.compile(r'\bLTAI[A-Za-z0-9]{12,30}\b')),
    'qcloud_ak_id': ('腾讯云 AccessKey ID', re.compile(r'\bAKID[A-Za-z0-9]{13,40}\b')),
    'jdcloud_ak_id': ('京东云 AccessKey ID', re.compile(r'\bJDC_[0-9A-Z]{25,40}\b')),
    'aws_ak_id': ('AWS AccessKey ID', re.compile(r'\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b')),
    'volcano_ak_id': ('火山引擎 AccessKey ID', re.compile(r'\b(?:AKLT|AKTP)[A-Za-z0-9]{35,50}\b')),
    'kingsoft_ak_id': ('金山云 AccessKey ID', re.compile(r'\bAKLT[A-Za-z0-9_-]{16,28}\b')),
    'gcp_ak_id': ('Google Cloud API Key', re.compile(r'\bAIza[0-9A-Za-z_-]{35}\b')),
    'bearer_token': ('Bearer 认证令牌', re.compile(r'\b[Bb]earer\s+[A-Za-z0-9._~+/=-]{20,500}\b')),
    'basic_token': ('Basic 认证凭据头', re.compile(r'\b[Bb]asic\s+[A-Za-z0-9+/]{18,}={0,2}\b')),
    'auth_token': ('Authorization 令牌赋值', re.compile(r'''["'\[]*[Aa]uthorization["'\]]*\s*[:=]\s*['"]?(?:[Tt]oken\s+)?[A-Za-z0-9_+/=-]{20,500}['"]?''')),
    'private_key': ('私钥文件头标记', re.compile(r'-----\s*BEGIN[ A-Z0-9_-]*PRIVATE KEY\s*-----')),
    'gitlab_v2_token': ('GitLab v2 令牌', re.compile(r'\bglpat-[A-Za-z0-9_=-]{20,28}\b')),
    'github_token': ('GitHub 访问令牌', re.compile(r'\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{30,255}\b')),
    'qcloud_api_gateway_appkey': ('腾讯云 API 网关 AppKey', re.compile(r'\bAPID[A-Za-z0-9]{32,42}\b')),
    'wechat_appid': ('微信 AppID', re.compile(r'\bwx[a-z0-9]{15,18}\b')),
    'wechat_corpid': ('企业微信 CorpID', re.compile(r'\bww[a-z0-9]{15,18}\b')),
    'wechat_id': ('微信公众号标识', re.compile(r'\bgh_[a-z0-9]{11,13}\b')),
    'password': ('疑似硬编码密码赋值', re.compile(r'''(?i)(?:admin_?pass|password|[a-z]{3,15}_?password|user_?pass|user_?pwd|admin_?pwd)['"]*\s*[:=]\s*['"][A-Za-z0-9!@#$%&*._-]{6,32}['"]''')),
    'wechat_webhookurl': ('企业微信机器人 Webhook', re.compile(r'https://qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[A-Za-z0-9-]{25,50}')),
    'dingtalk_webhookurl': ('钉钉机器人 Webhook', re.compile(r'https://oapi\.dingtalk\.com/robot/send\?access_token=[A-Za-z0-9]{40,80}')),
    'feishu_webhookurl': ('飞书机器人 Webhook', re.compile(r'https://open\.feishu\.cn/open-apis/bot/v2/hook/[A-Za-z0-9-]{25,50}')),
    'slack_webhookurl': ('Slack Webhook', re.compile(r'https://hooks\.slack\.com/services/[A-Za-z0-9_-]{6,12}/[A-Za-z0-9_-]{6,12}/[A-Za-z0-9_-]{15,24}')),
    'grafana_api_key': ('Grafana API Key', re.compile(r'\beyJrIjoi[A-Za-z0-9_+/-]{50,120}={0,2}\b')),
    'grafana_cloud_api_token': ('Grafana Cloud Token', re.compile(r'\bglc_[A-Za-z0-9_+/-]{32,200}={0,2}\b')),
    'grafana_service_account_token': ('Grafana Service Account Token', re.compile(r'\bglsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}\b')),
    'app_key': ('前端环境变量密钥赋值', re.compile(r'\b(?:VUE|APP|REACT|VITE|NEXT_PUBLIC)_[A-Z0-9_]{1,24}_(?:KEY|PASS|PASSWORD|TOKEN|SECRET|APIKEY)["\']*\s*[:=]\s*["\'][A-Za-z0-9_+/-]{12,100}={0,2}["\']')),
}

_ENDPOINT_PATTERN = re.compile(r'''["'](/(?:api|v\d+|admin|auth|user|login|graphql|swagger|actuator|internal|manage|system|upload|download|config)[A-Za-z0-9_./-]{0,80})["']''')
_SCRIPT_REF_PATTERN = re.compile(r'''["']((?:\.{0,2}/)?[A-Za-z0-9_./-]+\.js(?:\?[^"'\s]{0,64})?)["']''')
_INTERNAL_ADDR_PATTERN = re.compile(
    r'\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b'
    r'|\b[a-z0-9][a-z0-9-]{1,40}\.(?:internal|local|corp|lan|intranet)\b',
    re.I,
)


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.scripts = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == 'script':
            src = dict(attrs).get('src')
            if src:
                self.scripts.append(src)


def _same_origin_path(origin, candidate, scheme, base_host, port):
    parsed = urlsplit(urljoin(origin, candidate))
    try:
        effective_port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    except ValueError:
        return None
    if (parsed.scheme != scheme or (parsed.hostname or '').lower() != base_host.lower()
            or effective_port != port or parsed.username or parsed.password or not parsed.path.startswith('/')):
        return None
    return parsed.path + (('?' + parsed.query) if parsed.query else '')


def _fetch(target, port, path, timeout, encrypted, hostname, limit):
    conn = http_connection(target, port, max(1.0, min(float(timeout), 4.0)), encrypted, hostname, verify=False)
    try:
        conn.request('GET', path, headers={
            'User-Agent': 'TraceGrid-JSAudit/1',
            'Connection': 'close',
            'Accept': 'application/javascript, text/javascript, text/html, */*',
            'Accept-Encoding': 'identity',
        })
        resp = conn.getresponse()
        data = resp.read(limit + 1)
        return resp.status, (resp.getheader('Content-Type') or '').lower(), data[:limit], len(data) > limit
    except (OSError, ValueError, http.client.HTTPException, TimeoutError):
        return None, '', b'', False
    finally:
        conn.close()


def js_audit(target, port, timeout=3.0, encrypted=False, hostname=None):
    """Crawl bounded same-origin JS assets (depth 2), audit 29 secret patterns, and extract API paths."""
    base_host = hostname or target
    scheme = 'https' if encrypted else 'http'
    origin = f'{scheme}://{base_host}' + (f':{port}' if port != (443 if encrypted else 80) else '') + '/'
    deadline = time.monotonic() + 24

    status, _, root_body, _ = _fetch(target, port, '/', timeout, encrypted, hostname, 131072)
    base = {'target': target, 'port': port, 'profile': 'native-js-audit', 'encrypted': encrypted,
            **({'serverName': hostname} if hostname else {})}
    if status is None:
        return {**base, 'available': False, 'status': 'unknown', 'scripts': [], 'endpoints': [],
                'checks': [{'id': 'js-audit-root', 'title': '前端 JS 敏感特征与接口审计', 'status': 'unknown',
                            'detail': 'GET / 未取得有效响应；未执行脚本分析。', 'recommendation': '确认 Web 服务可达后重试。'}],
                'observations': {}, 'reason': '目标 Web 页面未返回有效响应，未能执行前端脚本审计。'}

    root_text = root_body.decode('utf-8', 'replace')
    parser = _PageParser()
    parser.feed(root_text)

    queue, seen = [], set()
    def enqueue(raw):
        path = _same_origin_path(origin, raw, scheme, base_host, port)
        if path and path not in seen and len(seen) < MAX_SCRIPTS:
            seen.add(path)
            queue.append(path)

    for src in parser.scripts:
        enqueue(src)
    for match in _SCRIPT_REF_PATTERN.findall(root_text):
        enqueue(match)

    endpoints = set(_ENDPOINT_PATTERN.findall(root_text))
    internal_addrs = set(m.lower() for m in _INTERNAL_ADDR_PATTERN.findall(root_text))
    root_matches = {rid: len(pat.findall(root_text)) for rid, (_, pat) in JS_SENSITIVE_RULES.items() if pat.search(root_text)}
    records = []
    if root_matches:
        records.append({'path': '/', 'status': 'completed', 'httpStatus': status,
                        'bytesInspected': len(root_body), 'sha256': hashlib.sha256(root_body).hexdigest(),
                        'matchedTypes': root_matches})

    index = 0
    while index < len(queue) and time.monotonic() < deadline:
        path = queue[index]
        index += 1
        sc_status, sc_type, data, truncated = _fetch(target, port, path, timeout, encrypted, hostname, MAX_SCRIPT_BODY)
        clean_path = path.split('?', 1)[0][:500]
        if sc_status is None or not 200 <= sc_status < 300:
            records.append({'path': clean_path, 'status': 'unknown', 'httpStatus': sc_status})
            continue
        if not any(t in sc_type for t in ('javascript', 'ecmascript', 'text/plain', 'json')) and not clean_path.lower().endswith('.js'):
            records.append({'path': clean_path, 'status': 'unknown', 'httpStatus': sc_status})
            continue
        text = data.decode('utf-8', 'replace')
        matches = {rid: len(pat.findall(text)) for rid, (_, pat) in JS_SENSITIVE_RULES.items() if pat.search(text)}
        endpoints.update(_ENDPOINT_PATTERN.findall(text))
        internal_addrs.update(m.lower() for m in _INTERNAL_ADDR_PATTERN.findall(text))
        if len(queue) < MAX_SCRIPTS:
            for ref in _SCRIPT_REF_PATTERN.findall(text):
                enqueue(ref)
        records.append({'path': clean_path, 'status': 'completed', 'httpStatus': sc_status,
                        'bytesInspected': len(data), 'truncated': truncated,
                        'sha256': hashlib.sha256(data).hexdigest(), 'matchedTypes': matches})

    # Bounded read-only check for exposed .js.map SourceMap files (up to 4 discovered JS bundles)
    sourcemaps = []
    js_candidates = [r['path'] for r in records if r.get('status') == 'completed' and r['path'].lower().endswith('.js')][:4]
    for js_path in js_candidates:
        if time.monotonic() >= deadline:
            break
        map_path = js_path + '.map'
        m_status, _, m_data, _ = _fetch(target, port, map_path, timeout, encrypted, hostname, 4096)
        if m_status is not None and 200 <= m_status < 300:
            head = m_data.decode('utf-8', 'replace')
            if '"version"' in head and '"sources"' in head:
                sourcemaps.append(map_path)

    matched_records = [item for item in records if item.get('matchedTypes')]
    total_hits = sum(sum(item['matchedTypes'].values()) for item in matched_records)
    endpoint_list = sorted(endpoints)[:MAX_ENDPOINTS]
    internal_list = sorted(internal_addrs)[:16]
    checks = []
    if matched_records:
        kinds = sorted({JS_SENSITIVE_RULES[k][0] for rec in matched_records for k in rec['matchedTypes']})
        sample_paths = ', '.join(rec['path'] for rec in matched_records[:5])
        checks.append({
            'id': 'js-secret-candidate',
            'title': '前端脚本敏感特征发现',
            'status': 'review',
            'detail': f'在 {len(matched_records)} 个同源脚本/页面中匹配到 {total_hits} 条敏感特征（{", ".join(kinds)}）；样例路径：{sample_paths}。仅记录类型、路径和计数，未保存原始密钥值。',
            'recommendation': '核对相关前端文件，移除硬编码凭据/令牌/Webhook，改由后端受控代理并轮换受影响密钥。',
        })
    else:
        checks.append({
            'id': 'js-secret-candidate',
            'title': '前端脚本敏感特征发现',
            'status': 'unknown',
            'detail': f'已检查 {sum(r.get("status") == "completed" for r in records)} 个同源脚本（覆盖 29 类敏感特征规则），未发现匹配；受文件数与大小限制，不保证动态或外部脚本无敏感信息。',
            'recommendation': '结合构建产物与代码仓库进行完整密钥扫描。',
        })
    if sourcemaps:
        checks.append({
            'id': 'js-sourcemap-exposed',
            'title': '前端构建产物暴露 SourceMap (.js.map) 源码映射文件',
            'status': 'review',
            'detail': f'只读请求确认 {len(sourcemaps)} 个 SourceMap 文件可直接下载（样例：{", ".join(sourcemaps[:4])}）；未保存源码正文。',
            'recommendation': '在生产构建中关闭 sourceMap 生成，或在 Web 服务器禁止对外提供 *.map 文件。',
        })
    if internal_list:
        checks.append({
            'id': 'js-internal-address-leak',
            'title': '前端脚本包含疑似内网 IP 或内部域名线索',
            'status': 'review',
            'detail': f'在前端资源中观察到 {len(internal_list)} 处内网/保留网段地址线索（样例：{", ".join(internal_list[:5])}）。',
            'recommendation': '清理构建配置中的测试/内网环境地址，避免暴露内部网络拓扑与服务域名。',
        })
    if endpoint_list:
        checks.append({
            'id': 'js-endpoints-extracted',
            'title': '前端脚本提取接口路径',
            'status': 'pass',
            'detail': f'提取到 {len(endpoint_list)} 条同源接口/管理路径线索（样例：{", ".join(endpoint_list[:6])}）。',
            'recommendation': '确认提取出的管理与 API 路径均已实施身份认证与最小权限访问控制。',
        })

    return {
        **base,
        'available': True,
        'status': 'partial' if any(r.get('status') == 'unknown' for r in records) else 'completed',
        'httpStatus': status,
        'scripts': records,
        'endpoints': endpoint_list,
        'sourcemaps': sourcemaps,
        'internalAddresses': internal_list,
        'checks': checks,
        'observations': {
            'scriptsInspected': sum(r.get('status') == 'completed' for r in records),
            'secretCandidateCount': total_hits,
            'secretRuleTypes': sorted({k for rec in matched_records for k in rec['matchedTypes']}),
            'sourcemapsExposed': len(sourcemaps),
            'internalAddressesFound': len(internal_list),
            'endpointsExtracted': len(endpoint_list),
        },
        'reason': (f'前端 JS 审计检查 {len(records)} 个同源资源，匹配 {total_hits} 条敏感特征，'
                   f'发现 {len(sourcemaps)} 个暴露 SourceMap、{len(internal_list)} 处内网线索，提取 {len(endpoint_list)} 条接口路径。'),
    }
