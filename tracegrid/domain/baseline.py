"""Local baseline policy: observable conditions, explicit gaps, no invented CVEs or scores."""
TITLES = {
    'disk-capacity': '系统磁盘可用容量', 'windows-uac': '用户账户控制 UAC',
    'windows-rdp': '远程桌面与网络级身份验证', 'windows-smb1': 'SMBv1 服务配置',
    'windows-guest': '内置来宾账号', 'windows-password-policy': '启用账号的口令要求',
    'windows-patch-recency': '最近补丁安装记录时效', 'windows-update-service': 'Windows Update 服务配置',
    'windows-bitlocker': '系统卷加密保护状态', 'windows-script-logging': 'PowerShell 脚本块日志策略',
    'linux-aslr': '地址空间随机化 ASLR', 'linux-ptrace': '进程跟踪 ptrace 限制',
    'linux-kernel-pointers': '内核指针访问限制', 'linux-kernel-logs': '内核日志读取限制',
    'linux-syn-cookies': 'TCP SYN Cookies', 'linux-icmp-redirects': 'ICMP 重定向接收',
    'linux-ip-forward': 'IPv4 转发配置', 'linux-shadow-permissions': 'shadow 文件权限',
    'linux-passwd-permissions': 'passwd 文件权限', 'linux-sudoers-permissions': 'sudoers 文件权限',
    'linux-sshd-permissions': 'SSH 配置文件权限', 'linux-root-accounts': 'UID 0 账号清单',
    'linux-listening-services': '本机监听与敏感服务暴露',
}


def baseline_judge(record):
    check, raw = record['check'], record.get('raw', {})
    title = TITLES[check]
    status, detail = 'unknown', '缺少可判定的记录'
    recommendation = '结合主机角色与组织策略复核；单项读数不表示整体安全或漏洞验证'
    if not record.get('available'):
        detail = record.get('reason', detail)
    elif check == 'disk-capacity':
        status = 'pass' if raw.get('freePercent', -1) >= 10 else 'review'
        detail = f"系统盘剩余 {raw.get('freePercent')}%；本地运维阈值 10%，并非安全漏洞标准"
    elif check.startswith('linux-') and check.endswith('-permissions'):
        mode, uid = raw.get('mode'), raw.get('uid')
        if type(mode) is int and type(uid) is int:
            safe = uid == 0 and not mode & 0o022 and (check != 'linux-shadow-permissions' or not mode & 0o007)
            status, detail = ('pass' if safe else 'review'), f"{raw.get('path')} uid={uid} mode={oct(mode)}；只读取元数据，未读取文件内容"
    elif check in ('linux-aslr', 'linux-ptrace', 'linux-kernel-pointers', 'linux-kernel-logs', 'linux-syn-cookies', 'linux-icmp-redirects', 'linux-ip-forward'):
        value = raw.get('value')
        if type(value) is int:
            safe = value == 2 if check == 'linux-aslr' else value == 0 if check in ('linux-icmp-redirects', 'linux-ip-forward') else value >= 1
            status, detail = ('pass' if safe else 'review'), f"{raw.get('path')}={value}"
            if check == 'linux-ip-forward':
                recommendation = '转发可能是路由器、容器宿主机的正常需求，按主机角色复核，不自动关闭'
    elif check == 'linux-root-accounts':
        accounts = raw.get('uidZeroAccounts')
        if isinstance(accounts, list):
            status, detail = ('pass' if accounts == ['root'] else 'review'), 'UID 0 账号：' + '、'.join(accounts)
    elif check == 'linux-listening-services':
        listeners = raw.get('listeners')
        if isinstance(listeners, list):
            sensitive = [item for item in listeners if item['address'] in ('0.0.0.0', '::', '*') and item['port'] in (21, 23, 445, 3389, 3306, 5432, 6379, 27017)]
            status = 'review' if sensitive else 'pass'
            detail = f"记录 {len(listeners)} 个 TCP 监听，其中 {len(sensitive)} 个敏感常用端口绑定通配地址；未证明网络实际可达"
    elif check == 'windows-uac' and type(raw.get('EnableLUA')) is int:
        status, detail = ('pass' if raw['EnableLUA'] == 1 else 'review'), f"EnableLUA={raw['EnableLUA']}"
    elif check == 'windows-rdp' and raw.get('Disabled') in (0, 1):
        disabled = raw['Disabled'] == 1
        status = 'pass' if disabled or raw.get('NLA') == 1 else 'review'
        detail = '远程桌面未启用' if disabled else f"远程桌面已启用，NLA={raw.get('NLA')}；未验证登录权限"
    elif check in ('windows-smb1', 'windows-guest', 'windows-script-logging'):
        field = {'windows-smb1': 'EnableSMB1Protocol', 'windows-guest': 'Enabled', 'windows-script-logging': 'EnableScriptBlockLogging'}[check]
        value = raw.get(field)
        if type(value) in (int, bool):
            safe = bool(value) if check == 'windows-script-logging' else not bool(value)
            status, detail = ('pass' if safe else 'review'), f'{field}={value}'
    elif check == 'windows-password-policy':
        rows = raw if isinstance(raw, list) else [raw]
        if rows and all(type(item.get('PasswordRequired')) is bool for item in rows):
            names = [item['Name'] for item in rows if not item['PasswordRequired']]
            status = 'review' if names else 'pass'
            detail = '未要求口令的启用账号：' + '、'.join(names) if names else '返回的启用账号均设置口令要求；未验证密码强度'
    elif check == 'windows-patch-recency' and type(raw.get('AgeDays')) is int:
        age = raw['AgeDays']
        status, detail = ('review' if age > 90 else 'pass'), f"最近可见补丁 {raw.get('HotFixID')}，距今 {age} 天；本地时效阈值 90 天，不证明补丁完整性"
    elif check == 'windows-update-service' and raw.get('StartMode'):
        status, detail = ('review' if raw['StartMode'] == 'Disabled' else 'pass'), f"更新服务启动模式 {raw['StartMode']}，当前 {raw.get('State')}；未查询缺失补丁"
    elif check == 'windows-bitlocker' and raw.get('ProtectionStatus') in ('On', 'Off'):
        status, detail = ('pass' if raw['ProtectionStatus'] == 'On' else 'review'), f"系统卷保护状态 {raw['ProtectionStatus']}；未读取恢复密钥"
    return {'id': check, 'title': title, 'status': status, 'detail': detail, 'recommendation': recommendation}
