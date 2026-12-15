"""Attach auditable repair and verification guidance to actual observations."""

WEB = {'title': 'Nginx 路径与访问控制', 'url': 'https://nginx.org/en/docs/http/ngx_http_core_module.html#location'}
REDIS = {'title': 'Redis 安全配置', 'url': 'https://redis.io/docs/latest/operate/oss_and_stack/management/security/'}
PLANS = {
    'gitHeadAccessible': (['将 .git 从发布目录移出，在 Web 服务层拒绝访问 .git 路径。', '检查访问日志；若历史配置含凭据，评估并轮换受影响密钥。'],
                         ['从相同探测位置复查 /.git/HEAD，确认返回拒绝或不存在，且不再返回仓库引用。', '确认网站正常访问和发布流程仍可用。'], [WEB]),
    'envFileAccessible': (['禁止 Web 访问 .env 及备份文件，将运行配置移到发布目录之外。', '根据该文件实际用途核查并轮换可能泄露的凭据，检查访问日志。'],
                         ['从相同探测位置复查 /.env，确认不再返回环境变量文件。', '检查其他环境配置文件和备份路径的访问限制。'], [WEB]),
    'directoryIndex': (['在对应站点关闭自动目录索引，例如 Nginx autoindex off。', '确认公开目录中的文件确为业务所需，移走配置与备份。'],
                       ['复查原路径不再出现 Index of/目录文件链接，业务下载入口仍可用。'],
                       [{'title': 'Nginx 目录索引配置', 'url': 'https://nginx.org/en/docs/http/ngx_http_autoindex_module.html'}]),
    'phpInfo': (['从生产发布目录删除 phpinfo 诊断页面及其备份。', '核查页面是否曾暴露路径或环境配置，按实际泄露内容处理。'],
                ['复查命中的诊断路径，确认不再出现 PHP Version 及运行配置页面。'], []),
    'apacheStatusAccessible': (['关闭不必要的 server-status；确需监控时限定为受信任的管理来源。'],
                              ['从本次探测位置访问 /server-status?auto，确认不再公开工作进程与统计信息。'], []),
    'corsReflectedCredentials': (['将允许来源收紧到明确的可信 Origin 白名单，不直接回显请求 Origin。', '结合登录态接口确认是否返回用户私有数据。'],
                                ['用非白名单 Origin 复查，不应同时返回反射的允许来源和 Allow-Credentials:true。', '验证合法前端的登录及跨域业务仍可用。'], []),
    'certificate-expired': (['更换与业务域名匹配且在有效期内的证书，部署完整中间证书链。', '检查自动续期任务、部署同步和系统时间。'],
                            ['使用相同域名/SNI 重新建立 TLS 连接，确认验证通过并记录新到期时间。'], []),
    'certificate-expiring': (['安排证书续期并部署到所有提供该域名服务的入口。'],
                             ['重新检查域名证书到期时间和自动续期状态。'], []),
    'certificate-ip-validation': (['核对业务域名、SNI、证书名称及组织信任 CA；私有 CA 场景补齐可信链。'],
                                  ['以真实业务域名和正确的信任库重连，确认名称和证书链验证结果。'], []),
    'smbv1': (['确认旧客户端依赖后停用 SMBv1，迁移至 SMBv2/3。', '仅允许实际业务来源访问 SMB。'],
              ['重复 SMB 协议协商，确认不再提供 NT LM 0.12/SMBv1，验证文件共享业务。'], []),
    'smb-signing': (['在客户端和服务端的 SMB 策略中按业务兼容性强制消息签名。', '收紧共享与网络访问权限，核对例外设备。'],
                    ['重复 SMB 安全模式协商，确认消息签名为 required 而非 enabled but not required。'], []),
    'smb1-signing-disabled': (['停用 SMBv1；仍需兼容时先完成依赖梳理并限制网络来源。', '对受支持协议强制消息签名。'],
                             ['重复 SMB 协商，确认旧协议或未签名能力不再提供。'], []),
    'ssh-weak-algorithms': (['根据协商结果移除实际命中的弱 KEX、HostKey 和 Cipher，保留现代算法。', '上线前验证运维客户端兼容性，备份原配置并准备回退。'],
                            ['重复 SSH 算法枚举，确认命中的弱算法不再出现在允许列表。', '使用受支持客户端验证正常登录。'], []),
    'tls-weak-protocols': (['在该服务入口停用实际命中的旧 TLS 协议和弱套件，优先使用 TLS 1.2/1.3。', '同步检查反向代理与应用入口，验证业务兼容性。'],
                          ['重复 TLS 协商，确认原先命中的旧协议/弱套件无法再协商。', '确认正常客户端仍能完成 TLS 连接。'], []),
    'redis-info-access': (['将 Redis 绑定到所需接口并限制受信任来源；启用 ACL/认证并使用最小权限账号。'],
                          ['从相同探测位置无凭据执行相同 INFO 请求，应被拒绝或不可达。', '验证业务使用受控凭据仍可正常访问。'], [REDIS]),
    'rdp-legacy-security': (['按系统与业务兼容性要求强制网络级身份验证和现代 RDP 安全协商。', '将 RDP 限定到管理网络或受控跳板。'],
                            ['重复 RDP 协商，确认旧式 Native RDP 不再被接受。', '验证授权运维客户端可正常登录。'], []),
    'ms17-010': (['根据实际 Windows 版本核对 MS17-010 及后续替代更新，按变更流程安装适用补丁。', '检查 SMBv1 依赖并限制 TCP/445 的可访问来源。'],
                ['用同一只读检测复查不再命中，并在主机侧核对补丁安装与重启状态。'], []),
}
ALIASES = {'tracegrid-git-metadata': 'gitHeadAccessible', 'tracegrid-directory-index': 'directoryIndex',
           'tracegrid-phpinfo': 'phpInfo'}
CANDIDATE = {'certificate-ip-validation', 'corsReflectedCredentials', 'sessionHttpOnlyMissing', 'sessionSameSiteMissing'}
REFERENCES = {
    'smbv1': [('Microsoft SMB 协议管理', 'https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3')],
    'smb-signing': [('Microsoft SMB 消息签名', 'https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing')],
    'ssh-weak-algorithms': [('OpenSSH sshd_config', 'https://man.openbsd.org/sshd_config')],
    'tls-weak-protocols': [('TLS 1.0/1.1 弃用说明 RFC 8996', 'https://www.rfc-editor.org/rfc/rfc8996')],
    'ms17-010': [('Microsoft MS17-010 公告', 'https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010')],
    'hsts': [('HTTP Strict Transport Security RFC 6797', 'https://www.rfc-editor.org/rfc/rfc6797')],
}


def enrich(finding):
    key = ALIASES.get(finding.get('issueKey'), finding.get('issueKey'))
    confidence = 'candidate' if finding.get('kind') == 'vulnerability' or key in CANDIDATE else 'confirmed'
    result = {**finding, 'confidence': finding.get('confidence', confidence),
              'evidenceSummary': finding.get('evidenceSummary') or finding['description']}
    if result['confidence'] == 'confirmed' and not finding.get('remediation'):
        result['status'] = '已确认配置现象'
    steps, verification, references = PLANS.get(key, ([finding['recommendation']],
        ['修复后从相同网络位置重复该检测，对照原始响应确认问题条件不再出现。'], []))
    references = references + [{'title': title, 'url': url} for title, url in REFERENCES.get(key, [])]
    result.setdefault('remediation', {'steps': steps, 'verification': verification, 'references': references})
    return result
