"""Native bounded read-only Web sensitive path, API root, and admin entrance discovery engine.

Uses dual Soft-404 baseline suppression (status + length + content hash) to eliminate catch-all
SPA and custom error-page false positives. Never persists sensitive file contents.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import re
import time
from .services import http_connection

MAX_BODY = 16384

# Curated read-only defensive discovery paths: (path, category, severity, label)
CURATED_PATHS = (
    # Metadata & Policies
    ('/robots.txt', '元数据与策略', 'info', 'Robots 爬取声明'),
    ('/sitemap.xml', '元数据与策略', 'info', '站点地图'),
    ('/.well-known/security.txt', '元数据与策略', 'info', '安全披露声明'),
    ('/crossdomain.xml', '元数据与策略', 'low', 'Flash 跨域策略文件'),
    ('/clientaccesspolicy.xml', '元数据与策略', 'low', 'Silverlight 跨域策略'),
    # Admin & Management Entrances
    ('/admin/', '管理入口', 'medium', '后台管理入口'),
    ('/admin/login', '管理入口', 'medium', '后台登录页'),
    ('/manage/', '管理入口', 'medium', '管理后台路径'),
    ('/manager/', '管理入口', 'medium', '管理器路径'),
    ('/console/', '管理入口', 'medium', '控制台路径'),
    ('/dashboard/', '管理入口', 'low', '运维仪表盘入口'),
    ('/system/', '管理入口', 'low', '系统管理路径'),
    ('/backend/', '管理入口', 'medium', '后端管理路径'),
    ('/login', '管理入口', 'info', '认证登录入口'),
    ('/portal/', '管理入口', 'info', '门户入口'),
    # API & Documentation
    ('/api/', 'API 与文档', 'info', 'API 根路径'),
    ('/api/v1/', 'API 与文档', 'info', 'API v1 路径'),
    ('/api/v2/', 'API 与文档', 'info', 'API v2 路径'),
    ('/api-docs', 'API 与文档', 'medium', 'API 文档入口'),
    ('/swagger/', 'API 与文档', 'medium', 'Swagger 文档路径'),
    ('/swagger.json', 'API 与文档', 'medium', 'Swagger JSON 描述'),
    ('/openapi.yaml', 'API 与文档', 'medium', 'OpenAPI YAML 描述'),
    ('/redoc', 'API 与文档', 'medium', 'ReDoc 接口文档'),
    ('/graphql', 'API 与文档', 'medium', 'GraphQL 接口'),
    # Monitoring & Diagnostics
    ('/health', '监控与调试', 'low', '健康检查端点'),
    ('/healthz', '监控与调试', 'low', 'K8s 健康检查端点'),
    ('/readyz', '监控与调试', 'low', '就绪检查端点'),
    ('/status', '监控与调试', 'low', '状态端点'),
    ('/info', '监控与调试', 'low', '信息端点'),
    ('/version', '监控与调试', 'low', '版本信息端点'),
    ('/metrics', '监控与调试', 'medium', '监控指标端点'),
    ('/debug/', '监控与调试', 'high', '调试路径'),
    ('/debug/pprof/', '监控与调试', 'high', 'Go pprof 性能调试端点'),
    ('/phpinfo.php', '监控与调试', 'high', 'PHP 诊断页面'),
    ('/info.php', '监控与调试', 'high', 'PHP 信息页面'),
    ('/test.php', '监控与调试', 'medium', '测试脚本页面'),
    ('/trace', '监控与调试', 'medium', '请求追踪调试端点'),
    ('/env', '监控与调试', 'high', '环境变量端点'),
    ('/jolokia/', '监控与调试', 'high', 'Jolokia JMX HTTP 桥接'),
    # Sensitive Files, Backups & Source Metadata
    ('/.env', '备份与敏感文件', 'high', '环境变量配置文件'),
    ('/.env.bak', '备份与敏感文件', 'high', '备份环境配置文件'),
    ('/.git/HEAD', '备份与敏感文件', 'high', 'Git 仓库头元数据'),
    ('/.DS_Store', '备份与敏感文件', 'medium', 'macOS 目录元数据'),
    ('/.htpasswd', '备份与敏感文件', 'high', 'Apache 认证凭据文件'),
    ('/backup.zip', '备份与敏感文件', 'high', '备份归档文件'),
    ('/backup.sql', '备份与敏感文件', 'high', 'SQL 备份文件'),
    ('/dump.sql', '备份与敏感文件', 'high', '数据库转储文件'),
    ('/www.zip', '备份与敏感文件', 'high', '网站源码归档'),
    ('/config.php.bak', '备份与敏感文件', 'high', '备份配置文件'),
    ('/settings.json', '备份与敏感文件', 'medium', '应用配置 JSON'),
    ('/package.json', '备份与敏感文件', 'low', 'Node 依赖清单'),
    ('/composer.json', '备份与敏感文件', 'low', 'PHP 依赖清单'),
    ('/error.log', '备份与敏感文件', 'medium', '运行错误日志文件'),
    ('/access.log', '备份与敏感文件', 'medium', '访问日志文件'),
)


def _probe_path(target, port, path, timeout, encrypted, hostname):
    conn = http_connection(target, port, max(0.8, min(float(timeout), 2.5)), encrypted, hostname, verify=False)
    try:
        conn.request('GET', path, headers={
            'User-Agent': 'TraceGrid-DirAudit/1',
            'Connection': 'close',
            'Accept-Encoding': 'identity',
        })
        resp = conn.getresponse()
        body = resp.read(MAX_BODY + 1)[:MAX_BODY]
        ctype = (resp.getheader('Content-Type') or '').lower()
        location = (resp.getheader('Location') or '')[:160]
        title_match = re.search(r'<title[^>]*>(.*?)</title>', body.decode('utf-8', 'replace'), re.I | re.S) if 'html' in ctype else None
        title = re.sub(r'\s+', ' ', title_match.group(1)).strip()[:100] if title_match else ''
        return {
            'status': resp.status,
            'length': len(body),
            'hash': hashlib.sha256(body).hexdigest(),
            'contentType': ctype[:80],
            'location': location,
            'title': title,
        }
    except (OSError, ValueError, http.client.HTTPException, TimeoutError):
        return None
    finally:
        conn.close()


def dir_audit(target, port, timeout=1.5, encrypted=False, hostname=None):
    """Run bounded read-only sensitive path & directory discovery with Soft-404 baseline suppression."""
    base = {'target': target, 'port': port, 'profile': 'native-dir-audit', 'encrypted': encrypted,
            **({'serverName': hostname} if hostname else {})}
    b1 = _probe_path(target, port, '/.tg-notfound-baseline-a71d', timeout, encrypted, hostname)
    if b1 is None:
        return {**base, 'available': False, 'status': 'unknown', 'discoveredPaths': [], 'checks': [],
                'observations': {}, 'reason': '目标 Web 端口未返回有效 HTTP 响应，未能执行敏感路径发现。'}
    b2 = _probe_path(target, port, '/.tg-notfound-baseline-f92c/nested', timeout, encrypted, hostname)
    baseline_hashes = {item['hash'] for item in (b1, b2) if item}
    baseline_sigs = {(item['status'], item['length']) for item in (b1, b2) if item and item['status'] == 200}

    deadline = time.monotonic() + 24

    def check_entry(entry):
        path, category, severity, label = entry
        if time.monotonic() >= deadline:
            return None
        res = _probe_path(target, port, path, timeout, encrypted, hostname)
        if res is None:
            return None
        status = res['status']
        if status not in (200, 206, 301, 302, 401, 403):
            return None
        # Soft-404 suppression against dual baselines
        if res['hash'] in baseline_hashes:
            return None
        if status == 200 and (status, res['length']) in baseline_sigs:
            return None
        # Ignore generic 403/301 unless high-value or distinct
        if status == 403 and category not in ('管理入口', '监控与调试', '备份与敏感文件'):
            return None
        # Binary/backup extensions returning HTML are almost always SPA fallback pages
        if path.endswith(('.zip', '.sql', '.bak', '.log', '.json', '.yaml')) and 'text/html' in res['contentType']:
            return None
        return {
            'path': path,
            'category': category,
            'severity': severity if status in (200, 206) else 'info',
            'label': label,
            'httpStatus': status,
            'contentLength': res['length'],
            'contentType': res['contentType'],
            'title': res['title'],
            'location': res['location'],
        }

    found = []
    with ThreadPoolExecutor(max_workers=6) as pool:
        for item in pool.map(check_entry, CURATED_PATHS):
            if item:
                found.append(item)

    found.sort(key=lambda x: ({'high': 0, 'medium': 1, 'low': 2, 'info': 3}.get(x['severity'], 4), x['path']))
    high_or_med = [item for item in found if item['severity'] in ('high', 'medium')]
    checks = []
    if high_or_med:
        sample = ', '.join(f"{item['path']} ({item['httpStatus']})" for item in high_or_med[:6])
        checks.append({
            'id': 'sensitive-paths-exposed',
            'title': f'Web 目录发现 {len(high_or_med)} 处敏感路径或管理/调试入口',
            'status': 'review',
            'detail': f'经 Soft-404 基线抑制后确认可访问敏感路径：{sample}；未保存敏感文件正文。',
            'recommendation': '移除生产环境中的备份/日志/调试文件，将管理后台与文档端点限制在受信内网与身份认证之后。',
        })
    else:
        checks.append({
            'id': 'sensitive-paths-exposed',
            'title': 'Web 敏感目录与路径发现',
            'status': 'pass' if found else 'unknown',
            'detail': f'已探测 {len(CURATED_PATHS)} 条常见路径，记录 {len(found)} 条常规路径（未命中高/中危敏感文件）；未命中不代表不存在隐藏路径。',
            'recommendation': '持续收紧 Web 目录访问控制，关闭非必要索引与调试入口。',
        })

    return {
        **base,
        'available': True,
        'status': 'completed',
        'pathsChecked': len(CURATED_PATHS),
        'discoveredPaths': found,
        'checks': checks,
        'observations': {
            'pathsChecked': len(CURATED_PATHS),
            'pathsFound': len(found),
            'sensitivePathsFound': len(high_or_med),
        },
        'reason': f'Web 敏感目录与路径发现完成 {len(CURATED_PATHS)} 条只读探测，过滤 Soft-404 后发现 {len(found)} 条有效路径（其中敏感/管理路径 {len(high_or_med)} 条）。',
    }
