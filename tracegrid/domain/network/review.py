"""Evidence-backed service review. Never maps a port or product string directly to a CVE."""
from ..health import health_assessment
from ..plugins import active_risk_profile, apply_risk
from .plan import SPECS
from .nse_review import review_scripts
from .issues import issues, severity_of


def review_service(tool, result, ref):
    status, detail = 'unknown', result.get('reason', '未取得有效记录')
    if result.get('available'):
        status = 'pass'
        if tool == 'http_headers':
            headers = result['headers']
            missing = [name for name in ('x-content-type-options', 'content-security-policy') if not headers.get(name)]
            status = 'review' if missing else 'pass'
            detail = f"HTTP {result['httpStatus']}；Server: {headers.get('server', '未声明')}。"
            detail += '待复核的浏览器防护响应头：' + ', '.join(missing) if missing else '已观察到所检查响应头。'
        elif tool == 'tls_certificate':
            status = 'pass' if result.get('verifiedForIp') else 'review'
            if result.get('daysRemaining') is not None and result['daysRemaining'] < 30:
                status = 'review'
            detail = result.get('reason') or f"{result.get('protocol')}，证书剩余 {result.get('daysRemaining')} 天；已按 IP 与系统信任库验证。"
        elif tool == 'ssh_banner':
            status = 'review' if result['banner'].startswith(('SSH-1.', 'SSH-1.99')) else 'pass'
            detail = result['banner'] + '；Banner 是对端声明，未检查账号或服务端配置。'
        elif tool == 'nuclei_baseline':
            status = 'review' if result.get('matches') else 'unknown'
            detail = 'Nuclei HEAD 规则匹配到缺少 nosniff 响应头，需结合应用复核。' if result.get('matches') else '本项目 HTTP 规则无匹配；不能据此判定通过或不存在漏洞。'
        elif tool.startswith('nmap_'):
            status, detail = review_scripts(result)
    findings = issues(tool, result, ref)
    profile = active_risk_profile()
    findings = apply_risk(findings, profile)
    if tool != 'nuclei_baseline':
        status = 'review' if findings else 'unknown' if not result.get('available') or tool.startswith('nmap_') or tool == 'nuclei_checks' else 'pass'
        if tool == 'http_headers' and not findings:
            status = 'pass' if result.get('headers', {}).get('content-type', '').lower().startswith('text/html') and 200 <= result.get('httpStatus', 0) < 300 else 'unknown'
        if findings:
            detail = '；'.join(item['title'] for item in findings)
        elif tool == 'http_headers' and status == 'unknown':
            detail = '当前响应不是成功的 HTML 页面，浏览器策略检查不适用或证据不足。'
        elif tool == 'nuclei_checks':
            detail = result.get('reason', '所选规则未命中；不代表整个资产没有问题。')
    if tool in ('web_audit', 'service_audit', 'js_audit', 'service_auth_audit', 'app_exposure_audit', 'dir_audit', 'web_posture_audit', 'credential_audit'):
        parts = result.get('checks', [])
        status = 'review' if findings else 'unknown' if not parts or any(item['status'] == 'unknown' for item in parts) else 'pass'
        detail = result.get('reason') or '；'.join(item['title'] + '：' + item['detail'] for item in parts)
    return {'findings': findings, 'id': f"{tool}-{result['port']}", 'title': SPECS[tool][1] + f" · TCP/{result['port']}",
            'status': status, 'detail': detail, 'evidence': ref,
            **({'riskModel': f"{profile['id']}@{profile.get('version', '')}"} if profile else {}),
            **({'subchecks': [{**item, 'id': f"{tool}-{result['port']}-" + item['id'], 'evidence': ref}
                             for item in result.get('checks', [])]} if tool in ('web_audit', 'service_audit', 'js_audit', 'service_auth_audit', 'app_exposure_audit', 'dir_audit', 'web_posture_audit', 'credential_audit') else {}),
            'recommendation': '结合应用用途、组织基线和原始证据复核；检测候选不等于漏洞利用成功。'}


def service_assessment(asset, checks):
    displayed = [item for check in checks for item in check.get('subchecks', [check])]
    result = health_assessment(asset, displayed)
    legacy_ids = {check['id'] for check in checks if 'findings' not in check}
    legacy = [{**finding, 'category': '历史服务检查', 'status': '历史记录，待复核'} for finding in result['findings'] if finding['id'] in legacy_ids]
    current = {(finding.get('port'), finding.get('issueKey', finding['id'])): finding
               for check in checks for finding in check.get('findings', [])}
    result['findings'] = legacy + list(current.values())
    result['severity'] = severity_of(result['findings'])
    result['coverage'] = 'service-baseline'
    result['summary'] = f"服务检查 {len(displayed)} 项：通过 {sum(c['status']=='pass' for c in displayed)}，需复核 {sum(c['status']=='review' for c in displayed)}，未知 {sum(c['status']=='unknown' for c in displayed)}。仅覆盖实际返回的协议、配置与检测项目，未获取远程主机的完整配置。"
    result['source'] = '实际网络探测证据 · 服务层体检规则'
    profile = active_risk_profile()
    if profile:
        result['riskModel'] = f"{profile['id']}@{profile.get('version', '')}"
    return result
