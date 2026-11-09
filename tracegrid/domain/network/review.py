"""Evidence-backed service review. Never maps a port or product string directly to a CVE."""
from ..health import health_assessment
from .plan import SPECS
from .nse_review import review_scripts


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
    return {'id': f"{tool}-{result['port']}", 'title': SPECS[tool][1] + f" · TCP/{result['port']}",
            'status': status, 'detail': detail, 'evidence': ref,
            'recommendation': '结合应用用途、组织基线和原始证据复核；检测候选不等于漏洞利用成功。'}


def service_assessment(asset, checks):
    result = health_assessment(asset, checks)
    for finding in result['findings']:
        finding['category'] = '网络服务配置'
    result['coverage'] = 'service-baseline'
    result['summary'] = f"服务检查 {len(checks)} 项：通过 {sum(c['status']=='pass' for c in checks)}，需复核 {sum(c['status']=='review' for c in checks)}，未知 {sum(c['status']=='unknown' for c in checks)}。仅覆盖实际返回的协议、配置与检测项目，未执行漏洞利用或远程主机配置审计。"
    result['source'] = '实际网络探测证据 · 服务层体检规则'
    return result
