"""Turn concrete observations into individual issues; unknown output is never an issue."""
import re
from .remediation import enrich

RANK = {'unknown': -1, 'low': 0, 'medium': 1, 'high': 2, 'critical': 3}


def severity_of(findings):
    return max((f['severity'] for f in findings), key=lambda s: RANK.get(s, -1), default='unknown')


def issues(tool, result, ref):
    if not result.get('available'):
        return []
    port = result['port']
    found = []

    def add(key, title, detail, impact, fix, severity='medium', category='服务配置', cves=None):
        found.append({'id': f'{tool}-{port}-{key}', 'issueKey': key, 'title': title, 'severity': severity,
                      'category': category, 'kind': 'vulnerability' if cves else 'configuration',
                      'description': detail, 'impact': impact, 'recommendation': fix,
                      'evidence': ref, 'port': port, 'detector': tool, 'cves': cves or [],
                      'status': '检测命中' if cves else '已观察，需结合用途复核', 'verified': False})

    if tool == 'service_audit':
        observation = result.get('observations', {})
        rules = [
            ('redisInfoWithoutAuth', 'redis-info-access', '未认证请求可读取 Redis 服务信息',
             '确认当前采集位置无需凭据可读取服务元数据；尚未测试键值访问、写入或命令执行。',
             ['核对 Redis 业务访问来源，将 bind 与网络访问规则限制为所需接口和来源。',
              '配置 Redis ACL 用户与最小命令权限，取消不需要的匿名命令权限；为远程连接配置适用 TLS。',
              '通过变更流程发布配置并验证业务连接，避免直接停用仍在使用的账号。'],
             ['从原采集位置不带凭据重新执行 INFO server，应返回 NOAUTH/NOPERM 或无法连接。',
              '使用授权业务账号验证必要命令仍可用，并复核访问日志。'],
             [('Redis 安全配置', 'https://redis.io/docs/latest/operate/oss_and_stack/management/security/'),
              ('Redis INFO 命令', 'https://redis.io/docs/latest/commands/info/')]),
            ('memcachedStatsWithoutAuth', 'memcached-stats-access', '未认证请求可读取 Memcached 统计信息',
             '确认当前采集位置可以读取运行统计；未读取缓存键或缓存值，也未证明可写缓存。',
             ['将 Memcached 的监听接口和防火墙来源限制在业务主机及管理网络。',
              '核对当前协议及部署方式支持的认证方案；不具备认证时使用受控网络或代理隔离。',
              '核对 UDP 是否需要，对不需要的 UDP 监听按部署方式关闭。'],
             ['从非业务来源重试 stats 应被网络或认证拒绝。',
              '从授权业务位置确认正常缓存读写和连接量，再复查暴露面。'],
             [('Memcached 协议说明', 'https://github.com/memcached/memcached/blob/master/doc/protocol.txt'),
              ('Memcached 配置', 'https://docs.memcached.org/serverguide/configuring/')]),
            ('mongoDatabaseListWithoutAuth', 'mongodb-database-list-access', '未认证请求可读取 MongoDB 数据库清单',
             '确认匿名元数据命令返回数据库清单；未保存数据库名，未查询集合或文档，不能据此断言业务数据可读写。',
             ['将 MongoDB 绑定地址与网络来源限制为业务所需范围。',
              '根据部署类型启用访问控制并创建适用的最小权限用户，避免无认证开放数据库服务。',
              '验证管理与业务账号后按部署流程应用变更，远程访问使用适用 TLS。'],
             ['从原采集位置无凭据重试 listDatabases，应被认证或授权拒绝。',
              '使用授权账号核对仅可见必要数据库，并确认业务连接正常。'],
             [('MongoDB 访问控制', 'https://www.mongodb.com/docs/manual/core/authorization/'),
              ('MongoDB listDatabases', 'https://www.mongodb.com/docs/manual/reference/command/listDatabases/')]),
            ('elasticInfoWithoutAuth', 'search-cluster-info-access', '未认证请求可读取搜索集群身份信息',
             '确认未提供凭据即可读取产品与集群元数据；未查询索引、文档或修改集群，公开服务是否必要需结合用途确认。',
             ['核对 Elasticsearch/OpenSearch 部署的认证与角色配置，限制管理 API 的访问来源。',
              '为业务账号提供最小所需权限，使用受保护的传输与入口代理。',
              '避免将数据节点管理接口直接发布到不受控网络。'],
             ['无凭据访问原端点应返回 401/403 或被网络规则拒绝。',
              '使用业务身份验证必要搜索接口可用，管理与业务权限正确隔离。'],
             [('Elasticsearch 安全配置', 'https://www.elastic.co/docs/deploy-manage/security/set-up-basic-security'),
              ('Elasticsearch 身份接口', 'https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-info')]),
            ('elasticHealthWithoutAuth', 'search-cluster-health-access', '未认证请求可读取搜索集群健康信息',
             '确认未提供凭据即可读取集群状态和节点规模信息；未读取索引内容，不能据此认定数据访问或写入权限。',
             ['将集群健康与管理接口限制给明确的监控身份或可信来源。',
              '核对集群安全认证和监控角色，不依赖隐藏端口作为访问控制。'],
             ['从同一采集位置无凭据请求 /_cluster/health 应被拒绝。',
              '使用监控身份验证健康检查可用且权限不超出所需范围。'],
             [('Elasticsearch 安全配置', 'https://www.elastic.co/docs/deploy-manage/security/set-up-basic-security')]),
            ('dockerApiWithoutAuth', 'docker-api-info-access', '未认证请求可访问 Docker 管理接口元数据',
             '确认无需凭据或客户端证书即可访问 Docker API 元数据；未枚举容器或尝试管理操作，尚未证明可以接管宿主机。',
             ['将 Docker API 监听限制为本地 Unix socket 或可信管理网络，关闭不必要的远程 TCP 入口。',
              '确需远程访问时使用 SSH 或双向 TLS，并核对授权插件和访问来源。',
              '检查关联网络访问记录，评估此前暴露入口是否有异常管理请求。'],
             ['从原采集位置不带客户端身份请求 /version，应被认证或网络控制拒绝。',
              '使用受信管理身份核对远程管理仍可用，宿主机容器业务不受影响。'],
             [('保护 Docker daemon 访问', 'https://docs.docker.com/engine/security/protect-access/'),
              ('Docker Engine API', 'https://docs.docker.com/reference/api/engine/')]),
        ]
        check = next((item for item in result.get('checks', []) if item.get('status') == 'review'), {})
        for observed, key, title, impact, steps, verification, references in rules:
            if observation.get(observed) is not True:
                continue
            relevant = next((item for item in result.get('checks', []) if item.get('status') == 'review'
                             and (key.startswith('search-cluster-health') and item['id'] == 'elastic-health'
                                  or not key.startswith('search-cluster-health') and item['id'] != 'elastic-health')), check)
            detail = relevant.get('detail', '已取得可核对的协议元数据响应。')
            add(key, title, detail, impact, ' '.join(steps), 'medium', '服务访问控制')
            found[-1].update(confidence='confirmed', verified=True, status='已确认元数据可访问', evidenceSummary=detail,
                remediation={'steps': steps, 'verification': verification,
                             'references': [{'title': title, 'url': url} for title, url in references]})
    elif tool == 'nuclei_checks':
        for match in result.get('matches', []):
            add(match['templateId'], match['title'], '未提供凭据的固定请求满足响应匹配条件：' + match['matchedAt'],
                match['impact'], match['recommendation'], match['severity'], 'Web 配置与信息暴露',
                cves=match.get('cves') or None)
            found[-1].update(templateId=match['templateId'], templateVersion=match['version'], templateSha256=match['templateSha256'])
            if match.get('status'):
                found[-1]['status'] = match['status']
            if match.get('confidence'):
                found[-1]['confidence'] = match['confidence']
    elif tool == 'app_exposure_audit':
        for match in result.get('matches', []):
            add(match['templateId'], match['title'],
                f"只读核查 GET {match['matchedAt']} 返回 HTTP {match.get('httpStatus', 200)} 并命中 {match.get('app', 'Web')} 暴露特征。",
                match['impact'], match['recommendation'], match.get('severity', 'medium'), match.get('category', '配置与暴露核查'))
            found[-1].update(templateId=match['templateId'], confidence='confirmed', verified=True, status='只读规则命中')
    elif tool == 'credential_audit':
        for match in result.get('matches', []):
            add(f"{match['service']}-{match['username']}", f"{match['service'].upper()} 服务接受默认口令",
                f"{match['service'].upper()} 服务在任务授权范围内接受内置默认口令组合（用户名 {match['username']}）；密码未保存，未执行任何读写操作。",
                '使用出厂默认口令的服务是内网横向移动的常见入口；一旦确认需要立即改密并限制来源。',
                '立即修改默认口令为强口令，启用账户锁定策略，并把服务来源限制到受信网段。',
                'high', '默认凭据')
            found[-1].update(confidence='confirmed', verified=True, status='命中默认凭据，需立即处置')
            found[-1]['remediation'] = {'steps': ['立即将该账号默认口令更换为强口令，并检查是否还有同口令的其他账号。',
                                                   '启用失败锁定与来源限制，核对历史登录记录是否有异常来源。',
                                                   '修复后从同一位置重复验证，应返回认证失败。'],
                                        'verification': ['从原采集位置重试同一内置默认口令组合，应返回认证失败。',
                                                         '使用授权业务账号确认正常业务不受影响。'],
                                        'references': [{'title': 'CWE-798 硬编码凭据', 'url': 'https://cwe.mitre.org/data/definitions/798.html'}]}
    elif tool == 'dir_audit':
        for item in result.get('discoveredPaths', []):
            add('dir-' + re.sub(r'[^a-z0-9]+', '-', item['path'].lower()).strip('-'),
                f"Web 敏感路径暴露：{item['path']}（{item.get('label', item.get('category', '敏感路径'))}）",
                f"只读请求 GET {item['path']} 返回 HTTP {item['httpStatus']}（{item.get('contentLength', 0)} 字节，已排除 Soft-404 基线）；未保存敏感正文。",
                '敏感路径、备份文件、调试端点或管理后台直接暴露会扩大 Web 信息泄露与未授权访问面。',
                '移除非必要的备份/日志/调试文件，将后台与文档端点限制为仅受信内网与强认证访问。',
                item['severity'], item.get('category', 'Web 目录暴露'))
            found[-1].update(confidence='confirmed', verified=True, status='只读探测命中')
    elif tool == 'js_audit':
        obs = result.get('observations', {})
        if obs.get('secretCandidateCount'):
            matched = next((item for item in result.get('checks', []) if item.get('id') == 'js-secret-candidate'), {})
            add('js-secret-candidate', '前端脚本检出疑似敏感信息',
                matched.get('detail', '同源脚本匹配到敏感特征规则；匹配值未保存。'),
                '前端脚本中可能包含云访问密钥、令牌、Webhook 或凭据配置；仅记录特征类型和路径，未验证凭据有效性。',
                '核对前端源码与构建产物，移除硬编码凭据并通过服务端代理，立即轮换已暴露的真实密钥。',
                'medium', '网页脚本信息暴露')
        if obs.get('sourcemapsExposed'):
            matched = next((item for item in result.get('checks', []) if item.get('id') == 'js-sourcemap-exposed'), {})
            add('js-sourcemap-exposed', '前端构建产物暴露 SourceMap 源码映射文件',
                matched.get('detail', '发现可直接下载的 .js.map 文件；未保存源码正文。'),
                'SourceMap 可直接还原未压缩的前端源代码、内部路由与业务逻辑结构。',
                '在生产构建中关闭 sourceMap 输出，并在 Web 服务器禁止对外提供 *.map 文件。',
                'medium', '前端源码暴露')
        if obs.get('internalAddressesFound'):
            matched = next((item for item in result.get('checks', []) if item.get('id') == 'js-internal-address-leak'), {})
            add('js-internal-address-leak', '前端脚本包含疑似内网地址或内部域名线索',
                matched.get('detail', '前端资源中存在 RFC1918 或内部域名引用。'),
                '内网地址与域名泄露可能帮助外部人员绘制组织内部拓扑与测试环境结构。',
                '清理生产构建配置中的内网/测试地址引用，通过环境隔离避免泄露。',
                'low', '网页脚本信息暴露')
    elif tool == 'service_auth_audit':
        if result.get('protocol') in ('redis', 'memcached', 'mongodb') and any(
                result.get('observations', {}).get(k) for k in ('redisInfoWithoutAuth', 'memcachedStatsWithoutAuth', 'mongoDatabaseListWithoutAuth')):
            return issues('service_audit', result, ref)
        for check in result.get('checks', []):
            if check.get('status') != 'review':
                continue
            sev = 'high' if check['id'] in ('zookeeper-unauth', 'ftp-anonymous', 'vnc-no-auth', 'telnet-cleartext', 'snmp-public-community') else 'medium'
            add(check['id'], check['title'], check['detail'],
                '服务认证或传输配置存在明显安全缺口，可能允许未认证访问或明文凭据截获；未执行破坏性操作。',
                check.get('recommendation', '加固服务认证并限制网络访问来源。'), sev, '服务认证姿态')
            found[-1].update(confidence='confirmed', verified=True, status='协议握手实测确认')
    elif tool == 'web_posture_audit':
        for check in result.get('checks', []):
            if check.get('status') != 'review':
                continue
            sev = 'high' if check['id'] == 'unescaped-html-reflection' else 'low' if check['id'] in ('modern-security-headers', 'mixed-content-reference') else 'medium'
            add(check['id'], check['title'], check['detail'],
                '页面存在输入输出编码不足、详细错误回显、高风险 HTTP 方法或传输防护缺口，需结合业务逻辑复核。',
                check.get('recommendation', '加固 Web 输入输出编码、错误处理与传输加密配置。'), sev, 'Web 安全姿态')
    elif tool == 'web_audit':
        observation = result.get('observations', {})
        script_count = observation.get('javascriptSecretCandidates', 0)
        if script_count:
            matched = next((item for item in result.get('checks', []) if item.get('id') == 'javascript-secret-candidate'), {})
            add('javascript-secret-candidate', '网页脚本含疑似敏感信息', matched.get('detail', '同源脚本匹配到内置敏感信息特征；匹配内容未保存。'),
                '浏览器可下载的脚本中可能包含凭据或令牌；当前只确认特征匹配，未验证凭据有效性或权限。',
                '确认是否为真实凭据；若有效立即轮换，移除前端可访问凭据并通过服务端代理；检查相关访问日志。',
                'medium', '网页脚本信息暴露')
        for key, check_id, title, impact, fix, severity, category in (
            ('gitHeadAccessible', 'git-head', 'Web 可读取 Git 仓库元数据', '远程访问者可确认部署目录中的 Git 元数据；尚未请求 Git 对象或证明可恢复源代码。', '从 Web 根目录移除 .git，或在 Web 服务中禁止访问点目录。', 'medium', '元数据暴露'),
            ('envFileAccessible', 'env-file', 'Web 可读取环境配置文件', '公开响应符合环境变量赋值及敏感配置项特征，可能泄露应用或服务配置；未保存配置内容或尝试使用其中凭据。', '立即阻止 Web 访问 .env，核查访问日志并评估相关密钥轮换。', 'high', '配置文件暴露'),
            ('directoryIndex', 'directory-index', 'Web 服务公开目录索引', '目录列表可帮助远程访问者枚举公开文件；是否包含敏感资料需要资产负责人核对。', '关闭不必要的目录索引，限制公开目录内容。', 'medium', '文件目录暴露'),
            ('apacheStatusAccessible', 'server-status', 'Apache 运行状态可公开访问', '运行状态页可能暴露访问统计、工作进程和运行信息。', '关闭不必要的状态页，或仅允许受信任的管理来源访问。', 'medium', '运行信息暴露'),
            ('phpInfo', 'php-info', 'PHP 诊断页面可公开访问', '诊断页面可暴露运行版本、扩展和配置细节；未保存页面正文。', '删除公开 phpinfo 诊断文件，核查同类调试入口。', 'medium', '诊断信息暴露'),
            ('corsReflectedCredentials', 'cors', 'CORS 反射外部 Origin 并允许凭据', '本次无凭据请求观察到外部 Origin 与 Allow-Credentials:true；需结合登录态接口判断是否可跨站读取敏感数据。', '改用明确可信 Origin 白名单，结合认证接口复核跨来源响应。', 'medium', '跨来源访问策略'),
        ):
            if observation.get(key):
                matched = next((item for item in result.get('checks', []) if item['status'] == 'review' and item['id'] == check_id), {})
                add(key, title, matched.get('detail', 'GET 响应满足对应诊断页面特征；未保存响应正文。'), impact, fix, severity, category)
        for key, title, fix in (
            ('cookieSecureMissing', 'HTTPS 响应中的 Cookie 未设置 Secure', '对仅通过 HTTPS 使用的 Cookie 设置 Secure。'),
            ('sessionHttpOnlyMissing', '疑似会话 Cookie 未设置 HttpOnly', '确认会话用途后为认证 Cookie 配置 HttpOnly。'),
            ('sessionSameSiteMissing', '疑似会话 Cookie 未显式设置 SameSite', '按跨站业务需求显式配置 SameSite，并结合 CSRF 防护验证。'),
            ('sameSiteNoneWithoutSecure', 'SameSite=None 的 Cookie 未设置 Secure', '为 SameSite=None Cookie 设置 Secure 并确保仅通过 HTTPS 使用。'),
        ):
            if observation.get(key):
                add(key, title, f"GET / 观察到 {observation[key]} 条相关 Set-Cookie 配置；未保存 Cookie 名称或值。",
                    'Cookie 的传输或脚本访问限制不足；实际影响取决于 Cookie 用途和应用防护，尚未尝试会话利用。', fix, 'low', 'Cookie 安全配置')
        if observation.get('html'):
            for key, title, fix in (
                ('x-content-type-options', 'HTML 响应未启用 nosniff', '配置 X-Content-Type-Options: nosniff。'),
                ('content-security-policy', 'HTML 响应未声明 CSP', '依据实际资源来源配置并验证 CSP。'),
                ('framePolicy', 'HTML 页面未声明嵌入限制', '使用 CSP frame-ancestors 或 X-Frame-Options 限制页面嵌入。'),
            ):
                if observation.get(key) is False:
                    add(key, title, '成功 HTML 页面的实际 GET 响应缺少对应浏览器限制。', '浏览器侧防护不足，需结合页面交互及可控内容复核；不等于已发现 XSS 或点击劫持漏洞。', fix, 'low', '浏览器防护')
        if result.get('encrypted') and observation.get('hsts') is False:
            add('hsts', 'HTTPS 响应未声明有效 HSTS', '实际 HTTPS GET 响应未声明正值 HSTS max-age。',
                '浏览器首次或未建立策略时的 HTTP 访问仍依赖入口配置；不是已验证的降级攻击。', '确认全站 HTTPS 可用后设置合适的 HSTS 策略。', 'low', 'HTTPS 访问策略')
    elif tool == 'http_headers':
        headers = result.get('headers', {})
        # API, binary resources and authentication failures do not establish a browser policy defect.
        html = 'text/html' in headers.get('content-type', '').lower() and 200 <= result.get('httpStatus', 0) < 300
        if html:
            for key, title, impact, fix in [
                ('x-content-type-options', 'HTML 响应未启用 nosniff', '浏览器可能进行 MIME 类型猜测，风险取决于可控内容与资源类型。', '为适用响应配置 X-Content-Type-Options: nosniff。'),
                ('content-security-policy', 'HTML 响应未声明 CSP', '缺少限制脚本和资源来源的浏览器策略；不等于已发现 XSS。', '依据实际资源来源制定并验证 CSP，可先使用报告模式。')]:
                if not headers.get(key):
                    add(key, title, f'HEAD / 返回 HTTP {result["httpStatus"]}，Content-Type 为 HTML，未返回 {key}。', impact, fix, 'low', '浏览器防护')
    elif tool == 'tls_certificate':
        code, days = result.get('verificationCode'), result.get('daysRemaining')
        if code == 10 or days is not None and days < 0:
            add('certificate-expired', 'TLS 证书已过期', '证书校验报告过期，或有效期已结束。', '客户端可能拒绝连接，影响正常访问。', '更新证书及完整证书链，检查自动续期与系统时间。')
        elif days is not None and days < 30:
            add('certificate-expiring', 'TLS 证书即将到期', f'证书剩余 {days} 天。', '到期后可能导致连接失败。', '尽快续期并检查自动更新流程。', 'low')
        elif not result.get('verifiedForIp'):
            title = '当前域名的证书校验未通过' if result.get('serverName') else '当前 IP 连接的证书校验未通过'
            add('certificate-ip-validation', title, f'系统信任库/目标身份校验返回代码 {code}。', '此连接无法确认服务身份；私有 CA、名称不匹配或信任链均可能造成此结果，不能直接判为证书漏洞。', '使用业务域名、正确 SNI 和组织信任库复核证书链。', 'low')
    elif tool == 'ssh_banner' and result.get('banner', '').startswith(('SSH-1.', 'SSH-1.99')):
        add('ssh-legacy-version', 'SSH 声明支持旧协议', result['banner'], '旧协议兼容可能降低通信安全性，需用实际算法协商复核。', '核对服务配置，停用 SSHv1 兼容并升级维护版本。')
    elif tool.startswith('nmap_'):
        for record in result.get('scripts', []):
            script, text = record['id'], record.get('output', '')
            lower = text.lower()
            if not text.strip() or re.search(r'(?m)^\s*(error|failed|timed out)\b', lower):
                continue
            detail = script + '：' + text[:3500]
            if script == 'smb-vuln-ms17-010' and re.search(r'\bstate\s*:\s*vulnerable\b|(?m:^\s*vulnerable\s*:)', lower):
                cves = sorted(set(v.upper() for v in re.findall(r'CVE-\d{4}-\d{4,7}', text, re.I)))
                add('ms17-010', 'SMB MS17-010 检测命中', detail, '检测器报告 SMB 远程代码执行相关补丁缺口；需核对目标补丁，未尝试执行代码。', '依据操作系统版本安装厂商 MS17-010 修复，限制 SMB 访问并评估停用 SMBv1。', 'high', '补丁与漏洞', cves)
                found[-1].update(kind='vulnerability', status='检测命中')
            if script == 'smb-protocols' and ('nt lm 0.12' in lower or 'smbv1' in lower):
                add('smbv1', '服务支持 SMBv1', detail, '旧文件共享协议缺少现代安全保护，增加老旧协议攻击面。', '确认依赖后禁用 SMBv1，迁移至 SMBv2/3。')
            if script == 'smb2-security-mode' and ('signing enabled but not required' in lower or 'signing disabled' in lower):
                add('smb-signing', 'SMB 未强制消息签名', detail, '在具备相关网络条件时，中继或篡改风险增大。', '在兼容性验证后强制 SMB 签名，并收紧共享访问范围。')
            if script == 'smb-security-mode' and not any(item['issueKey'] == 'smb-signing' for item in found) and re.search(r'(?im)^\s*message_signing\s*:\s*(?:disabled|(?:enabled\s+but\s+)?not\s+required)\b', text):
                add('smb-signing', 'SMB 未强制消息签名', detail, '协商返回消息签名关闭或不强制，可能增加特定网络条件下的中继或篡改风险。', '结合客户端兼容性验证强制 SMB 消息签名，并限制共享访问来源。')
            if script == 'ssh2-enum-algos':
                weak = [v for v in ('diffie-hellman-group1-sha1', 'ssh-dss', 'arcfour', '3des-cbc') if v in lower]
                if weak:
                    add('ssh-weak-algorithms', 'SSH 提供弱算法', '协商清单包含：' + '、'.join(weak), '服务允许弱密钥交换、签名或加密算法；实际使用情况需结合客户端策略。', '从服务端允许列表中移除这些算法，保留现代算法并验证运维兼容。')
            if script == 'ssl-enum-ciphers':
                weak = [v for v in ('sslv3', 'tlsv1.0', 'tlsv1.1', 'rc4', '3des') if v in lower]
                if weak:
                    add('tls-weak-protocols', 'TLS 支持旧协议或弱密码套件', '服务协商清单包含：' + '、'.join(weak), '兼容旧客户端时可能采用安全性不足的通信参数。', '优先启用 TLS 1.2/1.3，停用旧协议、RC4 和 3DES 并验证业务兼容。')
            if script == 'redis-info' and (record.get('fields', {}).get('Version') or re.search(r'(?im)^\s*(redis_version\s*:|version\s*:?\s+\d+\.)', text)):
                add('redis-info-access', '无凭据请求可读取 Redis 信息', detail, '远程访问者可获取 Redis 版本和运行状态；未据此证明可读取或修改业务数据。', '核对 Redis ACL/认证和监听地址，限制可信来源访问。', 'medium', '访问控制')
            if script == 'rdp-enum-encryption' and re.search(r'(?im)^\s*native rdp\s*:\s*success', text):
                add('rdp-legacy-security', 'RDP 接受旧式安全协商', detail, '支持非 NLA 的旧式协商；不能据此证明可绕过登录认证。', '核对并按业务条件强制网络级身份验证，限制远程管理来源。')
    return [enrich(finding) for finding in found]
