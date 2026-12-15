"""Native defensive Web input-handling, form-protection, and error-disclosure posture auditor."""
import http.client
from html.parser import HTMLParser
import re
import time
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit
from .services import http_connection

MAX_PAGES = 8
MAX_BODY = 65536

_ERROR_SIGNATURES = (
    ('MySQL', re.compile(r'you have an error in your sql syntax|mysql_fetch|mysqli::', re.I)),
    ('PostgreSQL', re.compile(r'pg_query\(\)|psycopg2|unterminated quoted string at or near', re.I)),
    ('MSSQL', re.compile(r'microsoft ole db provider for sql server|unclosed quotation mark after', re.I)),
    ('Oracle', re.compile(r'\bORA-\d{5}\b', re.I)),
    ('SQLite', re.compile(r'sqlite3\.operationalerror|unrecognized token:', re.I)),
    ('Runtime Stack Trace', re.compile(r'Traceback \(most recent call last\):|java\.lang\.[A-Za-z]+Exception:|Fatal error:.*on line \d+|System\.NullReferenceException', re.I)),
)


class _LinkFormParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.forms = []
        self.script_srcs = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        mapping = dict(attrs)
        low = tag.lower()
        if low == 'a' and mapping.get('href'):
            self.links.append(mapping['href'])
        elif low == 'script' and mapping.get('src'):
            self.script_srcs.append(mapping['src'])
        elif low == 'form':
            self._form = {
                'action': mapping.get('action', ''),
                'method': (mapping.get('method') or 'get').lower(),
                'hasCsrf': False,
                'hasPassword': False,
                'inputs': [],
            }
            self.forms.append(self._form)
        elif low == 'input' and self._form is not None:
            name = (mapping.get('name') or '').lower()
            itype = (mapping.get('type') or 'text').lower()
            if itype == 'password':
                self._form['hasPassword'] = True
            if any(k in name for k in ('csrf', 'xsrf', '_token', 'authenticity_token', '__requestverificationtoken')):
                self._form['hasCsrf'] = True
            if name and itype in ('text', 'search', 'hidden', 'email', 'number'):
                self._form['inputs'].append(name)

    def handle_endtag(self, tag):
        if tag.lower() == 'form':
            self._form = None


def _get(target, port, path, timeout, encrypted, hostname):
    conn = http_connection(target, port, max(1.0, min(float(timeout), 3.0)), encrypted, hostname, verify=False)
    try:
        conn.request('GET', path, headers={'User-Agent': 'TraceGrid-WebPosture/2', 'Connection': 'close', 'Accept-Encoding': 'identity'})
        resp = conn.getresponse()
        body = resp.read(MAX_BODY + 1)[:MAX_BODY].decode('utf-8', 'replace')
        headers = {k.lower(): v[:256] for k, v in resp.getheaders()}
        return resp.status, headers.get('content-type', '').lower(), body, headers
    except (OSError, ValueError, http.client.HTTPException, TimeoutError):
        return None, '', '', {}
    finally:
        conn.close()


def _options_methods(target, port, timeout, encrypted, hostname):
    conn = http_connection(target, port, max(1.0, min(float(timeout), 2.5)), encrypted, hostname, verify=False)
    try:
        conn.request('OPTIONS', '/', headers={'User-Agent': 'TraceGrid-WebPosture/2', 'Connection': 'close'})
        resp = conn.getresponse()
        resp.read(1024)
        allow = resp.getheader('Allow') or resp.getheader('Public') or ''
        methods = [m.strip().upper() for m in allow.split(',') if m.strip()]
        return [m for m in methods if m in ('TRACE', 'TRACK', 'PUT', 'DELETE', 'CONNECT')]
    except (OSError, ValueError, http.client.HTTPException, TimeoutError):
        return []
    finally:
        conn.close()


def _same_origin_url(origin, candidate, scheme, host, port):
    parsed = urlsplit(urljoin(origin, candidate))
    try:
        eff_port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    except ValueError:
        return None
    if parsed.scheme != scheme or (parsed.hostname or '').lower() != host.lower() or eff_port != port:
        return None
    if not parsed.path.startswith('/'):
        return None
    return parsed


def web_posture_audit(target, port, timeout=2.0, encrypted=False, hostname=None):
    """Run bounded defensive Web input-encoding, form-protection, and error-disclosure checks."""
    base_host = hostname or target
    scheme = 'https' if encrypted else 'http'
    origin = f'{scheme}://{base_host}' + (f':{port}' if port != (443 if encrypted else 80) else '') + '/'
    deadline = time.monotonic() + 20

    status, root_ctype, body, root_headers = _get(target, port, '/', timeout, encrypted, hostname)
    base = {'target': target, 'port': port, 'profile': 'native-web-posture', 'encrypted': encrypted,
            **({'serverName': hostname} if hostname else {})}
    if status is None:
        return {**base, 'available': False, 'status': 'unknown', 'checks': [], 'observations': {},
                'reason': '目标 Web 页面未返回有效响应，未能执行 Web 姿态检查。'}

    parser = _LinkFormParser()
    parser.feed(body)
    param_urls = []
    seen_paths = set()
    for href in parser.links:
        parsed = _same_origin_url(origin, href, scheme, base_host, port)
        if parsed and parsed.query and parsed.path not in seen_paths:
            seen_paths.add(parsed.path)
            param_urls.append(parsed)
        if len(param_urls) >= MAX_PAGES:
            break

    error_hits = []
    reflection_hits = []
    dangerous_methods = _options_methods(target, port, timeout, encrypted, hostname)
    requests_sent = 2

    for kind, pattern in _ERROR_SIGNATURES:
        if pattern.search(body):
            error_hits.append({'path': '/', 'signature': kind})

    canary = 'tgcanary7f3a'
    encoding_probe = f'tg<{canary}>'
    for parsed in param_urls:
        if time.monotonic() >= deadline:
            break
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        if not pairs:
            continue
        first_key = pairs[0][0]
        encoded_pairs = [(k, encoding_probe if i == 0 else v) for i, (k, v) in enumerate(pairs)]
        probe_path = urlunsplit(('', '', parsed.path, urlencode(encoded_pairs), ''))
        p_status, p_ctype, p_body, _ = _get(target, port, probe_path, timeout, encrypted, hostname)
        requests_sent += 1
        if p_status is not None and 'text/html' in p_ctype and encoding_probe in p_body:
            reflection_hits.append({'path': parsed.path, 'parameter': first_key})
        if p_body:
            for kind, pattern in _ERROR_SIGNATURES:
                if pattern.search(p_body):
                    error_hits.append({'path': parsed.path, 'signature': kind})

        if time.monotonic() >= deadline:
            break
        err_pairs = [(k, f'{canary}__invalid' if i == 0 else v) for i, (k, v) in enumerate(pairs)]
        err_path = urlunsplit(('', '', parsed.path, urlencode(err_pairs), ''))
        _, _, e_body, _ = _get(target, port, err_path, timeout, encrypted, hostname)
        requests_sent += 1
        if e_body:
            for kind, pattern in _ERROR_SIGNATURES:
                if pattern.search(e_body):
                    error_hits.append({'path': parsed.path, 'signature': kind})

    post_forms_without_csrf = [f for f in parser.forms if f['method'] == 'post' and not f['hasCsrf']]
    insecure_login_forms = [f for f in parser.forms if f['hasPassword'] and not encrypted]
    mixed_content = []
    if encrypted:
        for src in parser.script_srcs:
            if src.lower().startswith('http://'):
                mixed_content.append(src[:120])
        for form in parser.forms:
            if (form.get('action') or '').lower().startswith('http://'):
                mixed_content.append(form['action'][:120])
    missing_modern_headers = []
    if 'text/html' in root_ctype and 200 <= status < 300:
        for hdr in ('referrer-policy', 'permissions-policy'):
            if hdr not in root_headers:
                missing_modern_headers.append(hdr)

    checks = []
    if error_hits:
        kinds = sorted({item['signature'] for item in error_hits})
        paths = sorted({item['path'] for item in error_hits})[:4]
        checks.append({
            'id': 'verbose-error-disclosure', 'title': 'Web 响应暴露数据库或运行堆栈错误信息', 'status': 'review',
            'detail': f'在 {", ".join(paths)} 观察到详细错误特征（{", ".join(kinds)}）；可能泄露底层组件与查询结构。',
            'recommendation': '生产环境关闭调试堆栈输出与数据库详细错误回显，统一返回脱敏错误页并记录至服务端日志。',
        })
    else:
        checks.append({
            'id': 'verbose-error-disclosure', 'title': 'Web 详细错误回显检查', 'status': 'pass' if param_urls else 'unknown',
            'detail': f'已检查首页与 {len(param_urls)} 个带参链接，未观察到常见数据库或堆栈错误回显。',
            'recommendation': '保持生产环境错误页面脱敏。',
        })

    if reflection_hits:
        sample = ', '.join(f"{h['path']}?{h['parameter']}" for h in reflection_hits[:4])
        checks.append({
            'id': 'unescaped-html-reflection', 'title': '查询参数在 HTML 中原样反射且未转义尖括号', 'status': 'review',
            'detail': f'在 {sample} 观察到良性标记中的尖括号未经 HTML 实体转义即回显；需重点复核输出编码与 XSS 防护。',
            'recommendation': '对所有用户输入在 HTML 上下文执行严格输出编码，并配合 CSP 降低脚本注入风险。',
        })
    elif param_urls:
        checks.append({
            'id': 'unescaped-html-reflection', 'title': 'HTML 输出编码复核', 'status': 'pass',
            'detail': f'已对 {len(param_urls)} 个同源参数链接进行良性尖括号转义测试，未观察到未转义 HTML 反射。',
            'recommendation': '继续保持模板自动转义与 CSP 策略。',
        })

    if insecure_login_forms:
        checks.append({
            'id': 'cleartext-password-form', 'title': 'HTTP 明文页面包含密码输入表单', 'status': 'review',
            'detail': f'在未加密 HTTP 首页发现 {len(insecure_login_forms)} 个密码提交表单，凭据传输缺少 TLS 保护。',
            'recommendation': '将登录与认证页面强制迁移至 HTTPS 并配置 HSTS。',
        })
    if post_forms_without_csrf:
        checks.append({
            'id': 'form-csrf-indicator', 'title': 'POST 表单缺少常见 CSRF 令牌字段线索', 'status': 'review',
            'detail': f'首页检测到 {len(post_forms_without_csrf)} 个 POST 表单未包含常见隐藏 CSRF 令牌字段（如依赖自定义 Header 或 SameSite 需结合业务确认）。',
            'recommendation': '为状态变更 POST 表单提供服务端校验的反 CSRF 令牌，并配合 SameSite Cookie 策略。',
        })
    if dangerous_methods:
        checks.append({
            'id': 'http-dangerous-methods', 'title': 'HTTP OPTIONS 声明允许高风险请求方法', 'status': 'review',
            'detail': f'OPTIONS / 的 Allow 响应头声明允许：{"、".join(dangerous_methods)}。未执行写入或删除操作。',
            'recommendation': '在 Web 服务器与反向代理中禁用 TRACE/TRACK，并仅对受认证 API 路径放行 PUT/DELETE。',
        })
    if mixed_content:
        checks.append({
            'id': 'mixed-content-reference', 'title': 'HTTPS 页面引用明文 HTTP 脚本或表单目标', 'status': 'review',
            'detail': f'HTTPS 首页引用 {len(mixed_content)} 处明文 HTTP 资源/提交目标（样例：{", ".join(mixed_content[:3])}）。',
            'recommendation': '将页面内所有脚本加载与表单提交目标统一升级为 HTTPS。',
        })
    if missing_modern_headers:
        checks.append({
            'id': 'modern-security-headers', 'title': 'HTML 响应缺少现代浏览器隐私与权限策略头', 'status': 'review',
            'detail': f'首页 HTML 响应缺少 {"、".join(missing_modern_headers)} 响应头。',
            'recommendation': '按业务需求配置 Referrer-Policy (如 strict-origin-when-cross-origin) 与 Permissions-Policy。',
        })

    observations = {
        'pagesInspected': 1 + len(param_urls),
        'formsFound': len(parser.forms),
        'verboseErrorCount': len(error_hits),
        'unescapedReflectionCount': len(reflection_hits),
        'cleartextPasswordForms': len(insecure_login_forms),
        'postFormsWithoutCsrf': len(post_forms_without_csrf),
        'dangerousHttpMethods': dangerous_methods,
        'mixedContentCount': len(mixed_content),
        'missingModernHeaders': missing_modern_headers,
    }
    return {
        **base,
        'available': True,
        'status': 'completed',
        'httpStatus': status,
        'requestsSent': requests_sent,
        'checks': checks,
        'observations': observations,
        'reason': f'Web 安全姿态检查完成 {requests_sent} 次只读探测（{len(param_urls)} 个参数链接、{len(parser.forms)} 个表单），记录 {len(checks)} 项观测。',
    }
