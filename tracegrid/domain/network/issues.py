"""Turn concrete observations into individual issues; unknown output is never an issue."""
import re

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

    if tool == 'nuclei_checks':
        for match in result.get('matches', []):
            add(match['templateId'], match['title'], '未提供凭据的固定请求满足响应匹配条件：' + match['matchedAt'],
                match['impact'], match['recommendation'], match['severity'], 'Web 配置与信息暴露')
            found[-1].update(templateId=match['templateId'], templateVersion=match['version'], templateSha256=match['templateSha256'])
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
            add('certificate-ip-validation', '当前 IP 连接的证书校验未通过', f'系统信任库/IP 校验返回代码 {code}。', '此连接无法确认服务身份；私有 CA、域名证书和 SNI 均可能造成此结果，不能直接判为证书漏洞。', '使用业务域名、正确 SNI 和组织信任库复核证书链。', 'low')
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
    return found
