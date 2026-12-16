"""Evidence-based health verdicts. Unknown checks never count as passes."""
from .baseline import TITLES, baseline_judge


def judge(record):
    check = record['check']
    if check in TITLES:
        return baseline_judge(record)
    title = {'firewall-profiles': '防火墙配置文件状态', 'defender-state': 'Defender 防护状态',
             'linux-ssh': 'SSH 有效配置', 'linux-firewall': 'nftables 入站默认策略',
             'lynis-audit': 'Lynis 扩展系统审计', 'host-platform': '主机平台支持'}.get(check, check)
    if not record.get('available'):
        return {'id': check, 'title': title, 'status': 'unknown', 'detail': record.get('reason', '未取得记录'),
                'recommendation': '检查系统支持和读取权限后重试'}
    raw = record['raw']
    if check == 'linux-ssh':
        root, password = raw.get('permitrootlogin'), raw.get('passwordauthentication')
        if root not in ('yes', 'no', 'prohibit-password', 'without-password', 'forced-commands-only') or password not in ('yes', 'no'):
            return {'id': check, 'title': title, 'status': 'unknown', 'detail': 'SSH 配置字段不完整', 'recommendation': '管理员核对 sshd 有效配置和 Match 条件'}
        review = root == 'yes' or password == 'yes'
        return {'id': check, 'title': title, 'status': 'review' if review else 'pass',
                'detail': f'PermitRootLogin={root}，PasswordAuthentication={password}',
                'recommendation': '结合业务需要复核 root 和口令登录；此检查不覆盖所有 SSH Match 条件或实际登录验证'}
    if check == 'linux-firewall':
        chains = raw.get('inputChains', [])
        state = 'unknown' if not chains else 'pass' if all(chain.get('policy') in ('drop', 'reject') for chain in chains) else 'review'
        return {'id': check, 'title': title, 'status': state,
                'detail': '；'.join(f"{item.get('family')}/{item.get('table')}/{item.get('name')}: {item.get('policy')}" for item in chains) or '未发现可判定的 nftables input 基链',
                'recommendation': '结合完整规则与实际业务复核；accept 默认策略可能配有显式拒绝规则，不等于漏洞'}
    if check == 'lynis-audit':
        return {'id': check, 'title': title, 'status': 'review' if raw.get('warnings') or raw.get('suggestions') else 'pass',
                'detail': f"工具报告 {len(raw.get('warnings', []))} 条警告、{len(raw.get('suggestions', []))} 条建议",
                'recommendation': '按原始报告逐项复核，工具建议不等于漏洞验证；未覆盖的项目不能计为通过'}
    if check == 'firewall-profiles':
        rows = raw if isinstance(raw, list) else [raw]
        if not rows or any(str(row.get('Enabled')).lower() not in ('true', 'false') for row in rows):
            return {'id': check, 'title': title, 'status': 'unknown', 'detail': '配置文件状态无法完整判定', 'recommendation': '在系统管理工具中核对配置'}
        disabled = [row.get('Name', '未知') for row in rows if str(row['Enabled']).lower() == 'false']
        return {'id': check, 'title': title, 'status': 'review' if disabled else 'pass',
                'detail': '存在关闭的配置文件：' + '、'.join(disabled) if disabled else '返回的防火墙配置文件均已启用',
                'recommendation': '结合当前网络配置文件和组织策略复核；不等同于规则有效性或整体网络安全验证'}
    enabled = raw.get('AntivirusEnabled')
    realtime = raw.get('RealTimeProtectionEnabled')
    if type(enabled) is not bool or type(realtime) is not bool:
        return {'id': check, 'title': title, 'status': 'unknown', 'detail': '防护状态字段缺失', 'recommendation': '在 Windows 安全中心核对状态'}
    passed = enabled and realtime
    return {'id': check, 'title': title, 'status': 'pass' if passed else 'review',
            'detail': 'Defender 杀毒与实时防护均已启用' if passed else 'Defender 杀毒或实时防护未启用，可能由其他防护产品接管',
            'recommendation': '核对 Windows 安全中心及其他杀毒产品；此项不证明主机无恶意软件'}


def health_assessment(asset, checks):
    # Sub-checks come from service tools with different key sets (e.g. credential audit
    # carries only detail/evidence). Read them defensively so one sparse check cannot
    # abort the whole assessment.
    findings = [{'id': check['id'], 'title': check['title'], 'severity': 'medium', 'category': '主机安全配置',
                 'description': check.get('detail', ''), 'recommendation': check.get('recommendation', '结合原始证据复核'),
                 'evidence': check.get('evidence'),
                 'status': '需复核', 'verified': False} for check in checks if check['status'] == 'review']
    passed = sum(check['status'] == 'pass' for check in checks)
    unknown = sum(check['status'] == 'unknown' for check in checks)
    return {'nodeId': asset['id'], 'asset': asset['name'], 'ip': asset['ip'], 'services': asset['services'],
            'severity': 'medium' if findings else 'low', 'coverage': 'host-baseline', 'checks': checks,
            'summary': f"本机只读检查 {len(checks)} 项：通过 {passed}，需复核 {len(findings)}，未检查 {unknown}。不是完整安全评级，未执行漏洞验证。",
            'findings': findings, 'source': '本机只读体检工具 · 原始观测与规则判定'}
