"""Bounded Web configuration observations. No redirects, credentials or saved response bodies."""
import hashlib
import http.client
from html.parser import HTMLParser
import re
import time
from urllib.parse import urljoin, urlsplit
from .services import http_connection

ORIGIN = 'https://tracegrid.invalid'
MAX_REQUESTS = 8
MAX_BODY = 65536
MAX_SCRIPTS = 6
MAX_SCRIPT_BODY = 262144
SCRIPT_RULES = {
    'aws-access-key-id': re.compile(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'),
    'aliyun-access-key-id': re.compile(r'\bLTAI[A-Za-z0-9]{12,30}\b'),
    'tencent-secret-id': re.compile(r'\bAKID[A-Za-z0-9]{13,40}\b'),
    'jdcloud-access-key-id': re.compile(r'\bJDC_[0-9A-Z]{25,40}\b'),
    'volcengine-access-key-id': re.compile(r'\bAK(?:LT|TP)[A-Za-z0-9]{35,50}\b'),
    'github-token': re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{30,})\b'),
    'gitlab-token': re.compile(r'\bglpat-[A-Za-z0-9_-]{20,}\b'),
    'google-api-key': re.compile(r'\bAIza[0-9A-Za-z_-]{35}\b'),
    'private-key-header': re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
    'jwt-token': re.compile(r'\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b'),
    'bearer-token': re.compile(r'\bBearer\s+[A-Za-z0-9._~+/=-]{20,500}\b', re.I),
    'webhook-token': re.compile(r'https://(?:qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=|oapi\.dingtalk\.com/robot/send\?access_token=|open\.feishu\.cn/open-apis/bot/v2/hook/)[A-Za-z0-9._-]{20,}', re.I),
    'credential-assignment': re.compile(r'''(?i)(?:password|passwd|client_secret|app_secret|access_token)\s*[:=]\s*["'][^"'\s]{8,}["']'''),
}


class _Scripts(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.sources = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == 'script':
            source = dict(attrs).get('src')
            if source:
                self.sources.append(source)


def _script_audit(target, port, hostname, encrypted, body, timeout):
    """Inspect bounded same-origin JS responses in memory; never retain matched values."""
    base_host = hostname or target
    scheme = 'https' if encrypted else 'http'
    origin = f'{scheme}://{base_host}' + (f':{port}' if port != (443 if encrypted else 80) else '') + '/'
    parser = _Scripts()
    parser.feed(body.decode('utf-8', 'replace'))
    urls, seen = [], set()
    for source in parser.sources:
        candidate = urljoin(origin, source)
        parsed = urlsplit(candidate)
        try:
            effective_port = parsed.port or (443 if parsed.scheme == 'https' else 80)
        except ValueError:
            continue
        if (parsed.scheme != scheme or (parsed.hostname or '').lower() != base_host.lower() or effective_port != port
                or parsed.username or parsed.password or not parsed.path.startswith('/')):
            continue
        path = parsed.path + (('?' + parsed.query) if parsed.query else '')
        if path not in seen:
            seen.add(path)
            urls.append(path)
        if len(urls) >= MAX_SCRIPTS:
            break

    records = []
    for path in urls:
        connection = http_connection(target, port, max(1, min(float(timeout), 3)), encrypted, hostname, verify=False)
        try:
            connection.request('GET', path, headers={'User-Agent': 'TraceGrid-WebAssessment/1', 'Connection': 'close',
                                                      'Accept': 'application/javascript, text/javascript, */*',
                                                      'Accept-Encoding': 'identity'})
            response = connection.getresponse()
            data = _read(response, MAX_SCRIPT_BODY, time.monotonic() + max(2, min(float(timeout), 5)))
            content_type = response.getheader('Content-Type', '').lower()
            if (not 200 <= response.status < 300 or len(data) > MAX_SCRIPT_BODY
                    or not any(value in content_type for value in ('javascript', 'ecmascript', 'text/plain'))
                    and not path.split('?', 1)[0].lower().endswith('.js')):
                records.append({'path': path.split('?', 1)[0][:500], 'status': 'unknown', 'httpStatus': response.status})
                continue
            text = data.decode('utf-8', 'replace')
            matches = {name: len(rule.findall(text)) for name, rule in SCRIPT_RULES.items() if rule.search(text)}
            records.append({'path': path.split('?', 1)[0][:500], 'status': 'completed', 'httpStatus': response.status,
                            'bytesInspected': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
                            'matchedTypes': matches})
        except (OSError, ValueError, http.client.HTTPException, TimeoutError):
            records.append({'path': path.split('?', 1)[0][:500], 'status': 'unknown', 'reason': '脚本响应无效或超时'})
        finally:
            connection.close()
    return records


def _read(response, limit, deadline):
    chunks, size = [], 0
    read = getattr(response, 'read1', None) or response.read
    while size <= limit:
        if time.monotonic() >= deadline:
            raise TimeoutError('Web audit time budget reached')
        chunk = read(min(8192, limit + 1 - size))
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    return b''.join(chunks)


def _cookies(headers):
    flags = []
    for key, value in headers:
        if key.lower() != 'set-cookie':
            continue
        parts = value.split(';')
        name = parts[0].partition('=')[0].strip()
        attrs = {part.strip().partition('=')[0].lower(): part.strip().partition('=')[2].lower()
                 for part in parts[1:]}
        flags.append({'sessionLike': bool(re.search(r'sess|auth|token|jwt|(?:^|_)sid(?:$|_)', name, re.I)),
                      'secure': 'secure' in attrs, 'httpOnly': 'httponly' in attrs,
                      'sameSite': attrs.get('samesite') if attrs.get('samesite') in ('lax', 'strict', 'none') else 'unspecified'})
    # Cookie names and values are deliberately excluded from retained evidence.
    return flags


def _summary(path, status, headers, body, truncated):
    allowed = {'server', 'x-powered-by', 'content-type', 'strict-transport-security',
               'x-content-type-options', 'content-security-policy', 'x-frame-options',
               'access-control-allow-origin', 'access-control-allow-credentials'}
    safe = {}
    for key, value in headers:
        if key.lower() in allowed:
            value = re.sub(r"nonce-[^\s;'\"]+", 'nonce-[redacted]', value, flags=re.I)
            safe[key.lower()] = value[:500]
    return {'path': path, 'status': 'completed', 'httpStatus': status, 'headers': safe,
            'bytesInspected': len(body), 'bodySha256': hashlib.sha256(body).hexdigest(),
            'truncated': truncated, 'cookies': _cookies(headers)}


def web_audit(target, port, timeout, encrypted=False, hostname=None, depth='light'):
    """One common Web assessment; the legacy depth field does not select a different workflow."""
    if depth not in ('light', 'deep'):
        raise ValueError('检查深度无效')
    records, checks = [], []
    deadline = time.monotonic() + 24
    wait = max(1, min(float(timeout) * 4, 3))

    def check(ident, title, state, detail, fix=''):
        checks.append({'id': ident, 'title': title, 'status': state, 'detail': detail, 'recommendation': fix})

    def request(path, origin=False, limit=MAX_BODY):
        if len(records) >= MAX_REQUESTS or time.monotonic() >= deadline:
            record = {'path': path, 'status': 'unknown', 'reason': '已达到本次 Web 检查请求或时间预算'}
            records.append(record)
            return record, b''
        connection = http_connection(target, port, wait, encrypted, hostname, verify=False)
        try:
            headers = {'User-Agent': 'TraceGrid-WebAssessment/1', 'Connection': 'close', 'Accept-Encoding': 'identity'}
            if origin:
                headers['Origin'] = ORIGIN
            connection.request('GET', path, headers=headers)
            response = connection.getresponse()
            if not 100 <= response.status <= 599:
                raise ValueError('Invalid HTTP status')
            body = _read(response, limit, deadline)
            record = _summary(path, response.status, response.getheaders(), body[:limit], len(body) > limit)
            if origin:
                record['requestOrigin'] = ORIGIN
            records.append(record)
            return record, body[:limit]
        except (OSError, ValueError, http.client.HTTPException):
            record = {'path': path, 'status': 'unknown', 'reason': 'GET 未取得完整有效响应'}
            records.append(record)
            return record, b''
        finally:
            connection.close()

    base = {'target': target, 'port': port, 'profile': 'http-security-audit', 'inspectionProfile': 'standard',
            'encrypted': encrypted, 'tlsIdentity': 'not-validated' if encrypted else 'not-applicable',
            **({'serverName': hostname} if hostname else {})}
    root, body = request('/')
    if root['status'] != 'completed':
        check('http-response', 'Web 实际响应', 'unknown', root['reason'])
        return {**base, 'available': False, 'status': 'unknown', 'checks': checks, 'records': records, 'requestCount': len(records),
                'observations': {}, 'reason': 'Web GET 无有效响应；未据此判断服务安全性'}

    headers = root['headers']
    html = 200 <= root['httpStatus'] < 300 and 'text/html' in headers.get('content-type', '').lower()
    observations = {'rootStatus': root['httpStatus'], 'html': html, 'cookieCount': len(root['cookies'])}
    check('http-response', 'Web 实际响应', 'pass', f"GET / 返回 HTTP {root['httpStatus']}；检查仅覆盖该服务响应。")
    script_records = _script_audit(target, port, hostname, encrypted, body, timeout) if html else []
    script_matches = [record for record in script_records if record.get('matchedTypes')]
    observations['javascriptFilesInspected'] = sum(record.get('status') == 'completed' for record in script_records)
    observations['javascriptSecretCandidates'] = sum(sum(record.get('matchedTypes', {}).values()) for record in script_matches)
    if script_matches:
        labels = {'aws-access-key-id': 'AWS 访问密钥标识', 'aliyun-access-key-id': '阿里云密钥标识',
                  'tencent-secret-id': '腾讯云密钥标识', 'jdcloud-access-key-id': '京东云密钥标识',
                  'volcengine-access-key-id': '火山引擎密钥标识', 'github-token': 'GitHub 令牌',
                  'gitlab-token': 'GitLab 令牌', 'google-api-key': 'Google API 密钥',
                  'private-key-header': '私钥标记', 'jwt-token': 'JWT 令牌',
                  'bearer-token': 'Bearer 令牌', 'webhook-token': '机器人 Webhook 凭据',
                  'credential-assignment': '疑似硬编码凭据'}
        kinds = sorted({labels[name] for record in script_matches for name in record['matchedTypes']})
        locations = ', '.join(record['path'] for record in script_matches[:5])
        check('javascript-secret-candidate', '网页脚本敏感信息线索', 'review',
              f"在 {len(script_matches)} 个同源脚本中发现 {observations['javascriptSecretCandidates']} 个疑似敏感字符串（{', '.join(kinds)}）；样例路径：{locations}。仅保留类型、路径和摘要，未保存字符串值。需确认是否为有效凭据及其权限。",
              '核对对应脚本源码与凭据用途；若确认有效，立即轮换并移除前端可访问凭据，改由服务端代理并检查访问日志。')
    elif not html or not script_records or any(item.get('status') == 'unknown' for item in script_records):
        check('javascript-secret-candidate', '网页脚本敏感信息线索', 'unknown',
              '未取得足够的同源 JavaScript 样本；本次结果不能说明其他页面、动态加载脚本或外部脚本不存在敏感信息。')
    else:
        check('javascript-secret-candidate', '网页脚本敏感信息线索', 'unknown',
              f"已检查 {observations['javascriptFilesInspected']} 个同源脚本，未发现内置规则匹配；扫描有数量和大小上限，不能据此证明脚本没有敏感信息。")
    if html:
        for name, title, fix in (
            ('x-content-type-options', '浏览器 MIME 嗅探防护', '为 HTML 和可控内容响应设置 X-Content-Type-Options: nosniff。'),
            ('content-security-policy', '页面内容安全策略', '根据业务实际资源配置 CSP，先在报告模式观察后启用。')):
            present = bool(headers.get(name)) and (name != 'x-content-type-options' or headers[name].lower() == 'nosniff')
            check(name, title, 'pass' if present else 'review',
                  f"GET / {'已声明' if present else '未声明有效的'} {name}。", fix)
            observations[name] = present
        csp = headers.get('content-security-policy', '').lower()
        framed = headers.get('x-frame-options', '').lower() in ('deny', 'sameorigin') or bool(re.search(r'(?:^|;)\s*frame-ancestors\s+[^;]+', csp))
        check('frame-policy', '页面嵌入限制', 'pass' if framed else 'review',
              'GET / 已声明页面嵌入限制。' if framed else 'GET / 未声明 X-Frame-Options 或 CSP frame-ancestors；需结合页面交互复核点击劫持风险。',
              '为适用页面限制允许嵌入的站点。')
        observations['framePolicy'] = framed
    else:
        check('html-policies', '页面浏览器策略', 'unknown', '本次响应不是成功 HTML 页面，未据此判定页面策略缺陷。')
    if encrypted:
        hsts = bool(re.search(r'(?i)(?:^|;)\s*max-age\s*=\s*[1-9]\d*', headers.get('strict-transport-security', '')))
        observations['hsts'] = hsts
        check('hsts', 'HTTPS 强制访问策略', 'pass' if hsts else 'review',
              'HTTPS 响应声明了有效 HSTS max-age。' if hsts else 'HTTPS 响应未声明有效 HSTS max-age；首次访问仍取决于入口与浏览器状态。',
              '确认全站 HTTPS 可用后配置合适的 HSTS max-age。')

    cookies = root['cookies']
    cookie_states = {
        'cookieSecureMissing': sum(encrypted and not item['secure'] for item in cookies),
        'sessionHttpOnlyMissing': sum(item['sessionLike'] and not item['httpOnly'] for item in cookies),
        'sessionSameSiteMissing': sum(item['sessionLike'] and item['sameSite'] == 'unspecified' for item in cookies),
        'sameSiteNoneWithoutSecure': sum(item['sameSite'] == 'none' and not item['secure'] for item in cookies),
    }
    observations.update(cookie_states)
    if cookies:
        detail = f"观察到 {len(cookies)} 条 Set-Cookie；HTTPS 缺 Secure {cookie_states['cookieSecureMissing']} 条、疑似会话 Cookie 缺 HttpOnly {cookie_states['sessionHttpOnlyMissing']} 条、缺显式 SameSite {cookie_states['sessionSameSiteMissing']} 条。未保存 Cookie 值。"
        check('cookie-flags', 'Cookie 传输与脚本访问限制', 'review' if any(cookie_states.values()) else 'pass', detail,
              '按 Cookie 用途设置 Secure、HttpOnly 和 SameSite，并验证登录与跨站业务兼容。')
    else:
        check('cookie-flags', 'Cookie 传输与脚本访问限制', 'unknown', '当前未登录响应没有设置 Cookie，不能判断登录态 Cookie 配置。')

    def directory_index(data):
        text = data.decode('utf-8', 'replace')
        return bool(re.search(r'<title[^>]*>\s*(?:Index of|Directory listing for)\s*/', text, re.I)
                    and re.search(r'<a\s[^>]*href\s*=', text, re.I))

    observations['directoryIndex'] = bool(html and directory_index(body))
    check('directory-index', 'Web 目录索引', 'review' if observations['directoryIndex'] else 'pass' if html else 'unknown',
          'GET / 返回目录索引标题和文件链接。' if observations['directoryIndex'] else '当前响应未出现目录索引特征；不代表其他目录没有索引。',
          '关闭不必要的目录索引，并核对公开目录内容。')
    root_text = body.decode('utf-8', 'replace')
    observations['phpInfo'] = bool(html and re.search(r'<title[^>]*>\s*phpinfo\(\)', root_text, re.I)
                                   and 'PHP Version' in root_text)

    if html or 200 <= root['httpStatus'] < 300:
        cors, _ = request('/', origin=True)
        if cors['status'] == 'completed' and 200 <= cors.get('httpStatus', 0) < 300 and cors.get('httpStatus') == root['httpStatus']:
            allowed = cors['headers'].get('access-control-allow-origin', '')
            credentials = cors['headers'].get('access-control-allow-credentials', '').lower() == 'true'
            reflected = allowed == ORIGIN
            observations['corsReflectedCredentials'] = reflected and credentials
            check('cors', '跨来源访问策略', 'review' if reflected and credentials else 'pass',
                  '无凭据 GET 对指定外部 Origin 返回同一 Origin 与 Allow-Credentials:true；是否暴露登录态数据需结合业务复核。'
                  if reflected and credentials else '本次指定 Origin 请求未观察到同时反射 Origin 并允许凭据；不代表所有接口均安全。',
                  '使用明确可信 Origin 白名单，对包含用户数据的接口验证认证与 CORS 策略。')
        else:
            check('cors', '跨来源访问策略', 'unknown', 'Origin 对照请求未取得可比较响应。')

        baseline, _ = request('/.tracegrid-not-found-7e9b4a', limit=16384)
        candidates = [('/.git/HEAD', 'git-head', 'Git 元数据访问'), ('/.env', 'env-file', '环境配置文件访问')]
        server = headers.get('server', '').lower()
        powered = headers.get('x-powered-by', '').lower()
        if 'apache' in server:
            candidates.append(('/server-status?auto', 'server-status', 'Apache 运行状态暴露'))
        if 'php' in powered or re.search(r'(?:wordpress|wp-content|\.php(?:[?"\s]|$))', root_text, re.I):
            candidates.append(('/phpinfo.php', 'php-info', 'PHP 诊断信息访问'))
        for path, ident, title in candidates:
            observed, content = request(path, limit=16384)
            if observed['status'] != 'completed':
                check(ident, title, 'unknown', observed['reason'])
                continue
            code = observed['httpStatus']
            text = content.decode('utf-8', 'replace')
            same_page = (baseline.get('status') == 'completed' and baseline.get('httpStatus') == code
                         and baseline.get('bodySha256') == observed.get('bodySha256'))
            success = code == 200 and not same_page and not observed.get('truncated')
            match = False
            if ident == 'git-head':
                match = success and bool(re.fullmatch(r'(?:ref: refs/(?:heads|tags)/[^\s]+|[a-fA-F0-9]{40}(?:[a-fA-F0-9]{24})?)\s*', text.strip()))
                observations['gitHeadAccessible'] = match
            elif ident == 'env-file':
                assignments = re.findall(r'(?m)^\s*(?:export\s+)?([A-Z_][A-Z0-9_]*)\s*=\s*[^\r\n]+', text)
                sensitive = sum(bool(re.search(r'DB_|DATABASE_|APP_KEY|SECRET|TOKEN|PASSWORD|AWS_|AZURE_|REDIS_|MAIL_|JWT_', key)) for key in assignments)
                match = success and 'text/html' not in observed['headers'].get('content-type', '').lower() and len(assignments) >= 2 and sensitive >= 2
                observations['envFileAccessible'] = match
                observed['assignmentCount'] = len(assignments)
                observed['sensitiveKeyCount'] = sensitive
            elif ident == 'server-status':
                match = success and bool(re.search(r'(?m)^Total Accesses:\s*\d+', text) and re.search(r'(?m)^(?:BusyWorkers|Scoreboard):', text))
                observations['apacheStatusAccessible'] = match
            elif ident == 'php-info':
                match = success and bool(re.search(r'<title[^>]*>\s*phpinfo\(\)', text, re.I) and 'PHP Version' in text)
                observations['phpInfo'] = observations['phpInfo'] or match
            observed['matchedSignature'] = match
            if match:
                check(ident, title, 'review', f'GET {path} 返回 HTTP 200，满足该信息类型特征；未保存响应正文或配置值。',
                      '禁止从 Web 根目录访问内部元数据、运行配置与诊断页面。')
            elif code in (401, 403, 404, 410):
                check(ident, title, 'unknown', f'GET {path} 返回 HTTP {code}，本次未取得该资源；不据此断言资源不存在或完整访问控制通过。')
            elif same_page:
                check(ident, title, 'unknown', f'GET {path} 与不存在路径的响应相同，可能是统一路由；不视为信息暴露。')
            else:
                check(ident, title, 'unknown', f'GET {path} 返回 HTTP {code}，未取得可靠特征；不据此判定通过或暴露。')

    incomplete = any(item['status'] == 'unknown' for item in records)
    return {**base, 'available': True, 'status': 'partial' if incomplete else 'completed',
            'httpStatus': root['httpStatus'], 'headers': headers, 'records': records, 'checks': checks,
            'scriptRecords': script_records, 'observations': observations, 'requestCount': len(records) + len(script_records),
            'reason': f"Web 检查完成 {len(records)} 次限定请求及 {len(script_records)} 个同源脚本复核，记录 {len(checks)} 项观测；不跟随跳转，不保存正文、Cookie 值或命中字符串。"}
