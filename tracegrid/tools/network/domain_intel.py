"""Native read-only domain DNS intelligence, CDN/WAF identification, and email security (SPF/DMARC) posture audit.

Performs strictly passive public DNS lookups for the user-authorized domain name without
actively probing unapproved IP addresses.
"""
import json
import socket
import urllib.error
import urllib.parse
import urllib.request

_CDN_PATTERNS = (
    ('Cloudflare', ('.cloudflare.net', '.cloudflare.com', '.cdn.cloudflare.net')),
    ('Akamai', ('.akamaiedge.net', '.akamai.net', '.edgesuite.net', '.edgekey.net')),
    ('Aliyun CDN / DCDN', ('.alikunlun.com', '.kunlun', '.aliyuncs.com', '.cdngslb.com', '.w.kunlunsl.com')),
    ('Tencent Cloud CDN', ('.dnsv1.com', '.cdn.dnsv1.com', '.qcloudcdn.com', '.tdnsv5.com')),
    ('AWS CloudFront', ('.cloudfront.net',)),
    ('Fastly', ('.fastly.net', '.fastlylb.net')),
    ('Wangsu / ChinaNetCenter', ('.wscdns.com', '.wscloudcdn.com', '.lxdns.com', '.ourdvs.com')),
    ('Qiniu CDN', ('.qiniudns.com', '.qbox.me')),
    ('Huawei Cloud CDN', ('.cdnhwc1.com', '.cdnhwc2.com', '.huaweicloud-dns.com')),
    ('Baidu Yunjiasu', ('.yunjiasu-cdn.net', '.bdydns.com')),
    ('Azure CDN / Front Door', ('.azureedge.net', '.azurefd.net')),
    ('Imperva / Incapsula', ('.incapdns.net', '.impervadns.net')),
)


def _doh_query(name, rtype, timeout=4.0):
    url = f'https://dns.google/resolve?name={urllib.parse.quote(name)}&type={urllib.parse.quote(rtype)}'
    req = urllib.request.Request(url, headers={'User-Agent': 'TraceGrid-DomainIntel/1', 'Accept': 'application/dns-json'})
    try:
        with urllib.request.urlopen(req, timeout=max(1.5, min(float(timeout), 6.0))) as resp:
            payload = json.loads(resp.read(65536).decode('utf-8', 'replace'))
        answers = payload.get('Answer') or []
        return [str(item.get('data', '')).strip().strip('"') for item in answers if item.get('data')]
    except (OSError, ValueError, urllib.error.URLError):
        return []


def _detect_cdn(cnames, a_records):
    lowered = [c.lower().rstrip('.') for c in cnames]
    for vendor, suffixes in _CDN_PATTERNS:
        for cname in lowered:
            if any(s in cname for s in suffixes):
                return {'detected': True, 'vendor': vendor, 'evidence': cname}
    if len(set(a_records)) >= 3:
        return {'detected': True, 'vendor': '疑似多节点 CDN / 负载均衡', 'evidence': f'解析返回 {len(set(a_records))} 个 A 记录'}
    return {'detected': False, 'vendor': '', 'evidence': ''}


def domain_intel(hostname, timeout=4.0):
    """Collect passive DNS records (A/AAAA/CNAME/MX/NS/TXT), CDN clues, and SPF/DMARC email posture."""
    domain = (hostname or '').strip().lower().rstrip('.')
    if not domain or '.' not in domain:
        return {'available': False, 'status': 'skipped', 'reason': '需要有效的公网域名才能执行域名情报与 DNS 姿态分析。',
                'records': {}, 'checks': [], 'observations': {}}

    a_records = _doh_query(domain, 'A', timeout)
    if not a_records:
        try:
            a_records = sorted({info[4][0] for info in socket.getaddrinfo(domain, None, socket.AF_INET)})
        except OSError:
            a_records = []
    aaaa_records = _doh_query(domain, 'AAAA', timeout)
    cname_records = _doh_query(domain, 'CNAME', timeout)
    mx_records = _doh_query(domain, 'MX', timeout)
    ns_records = _doh_query(domain, 'NS', timeout)
    txt_records = _doh_query(domain, 'TXT', timeout)
    dmarc_records = _doh_query('_dmarc.' + domain, 'TXT', timeout)

    records = {
        'A': a_records[:16],
        'AAAA': aaaa_records[:16],
        'CNAME': cname_records[:8],
        'MX': mx_records[:8],
        'NS': ns_records[:8],
        'TXT': [t[:200] for t in txt_records[:12]],
        'DMARC': [t[:200] for t in dmarc_records[:4]],
    }
    cdn = _detect_cdn(cname_records, a_records)

    spf = [t for t in txt_records if t.lower().startswith('v=spf1')]
    dmarc = [t for t in dmarc_records if 'v=dmarc1' in t.lower()]
    checks = []
    if cdn['detected']:
        checks.append({
            'id': 'domain-cdn-detected',
            'title': f'域名接入 CDN / 边缘防护（{cdn["vendor"]}）',
            'status': 'pass',
            'detail': f'通过 DNS 解析特征（{cdn["evidence"]}）识别到边缘代理/CDN，当前直接连接目标 IP 可能为边缘节点。',
            'recommendation': '确认源站 IP 未对外直接暴露，所有业务流量均经由 CDN/WAF 代理。',
        })
    if mx_records:
        if not spf:
            checks.append({
                'id': 'dns-spf-missing',
                'title': '域名存在 MX 邮件记录但未配置 SPF 防伪策略',
                'status': 'review',
                'detail': f'域名 {domain} 配置了 {len(mx_records)} 条 MX 记录，但 TXT 记录中未发现 v=spf1 策略。',
                'recommendation': '添加明确的 TXT SPF 记录（如 v=spf1 ... -all 或 ~all）降低域名被仿冒发信风险。',
            })
        elif any('+all' in item.lower() for item in spf):
            checks.append({
                'id': 'dns-spf-permissive',
                'title': '域名 SPF 记录配置为宽松的 +all',
                'status': 'review',
                'detail': f'域名 {domain} 的 SPF 记录包含 +all，等同于允许任意发件服务器冒用该域名发送邮件。',
                'recommendation': '将 SPF 末尾机制收紧为 ~all 或 -all，并仅列出授权邮件服务器。',
            })
        else:
            checks.append({
                'id': 'dns-spf-present',
                'title': '域名已配置 SPF 邮件防伪记录',
                'status': 'pass',
                'detail': f'观测到 SPF 策略：{spf[0][:140]}。',
                'recommendation': '保持 SPF 包含范围最小化并配合 DKIM/DMARC 使用。',
            })
        if not dmarc:
            checks.append({
                'id': 'dns-dmarc-missing',
                'title': '域名存在 MX 邮件记录但未配置 DMARC 策略',
                'status': 'review',
                'detail': f'_dmarc.{domain} 未查询到 v=DMARC1 记录，缺少仿冒邮件处置与报告机制。',
                'recommendation': '在 _dmarc.' + domain + ' 发布 DMARC 记录（初期可 p=none 收集报告，逐步升级至 quarantine/reject）。',
            })
        else:
            checks.append({
                'id': 'dns-dmarc-present',
                'title': '域名已配置 DMARC 策略',
                'status': 'pass',
                'detail': f'观测到 DMARC 记录：{dmarc[0][:140]}。',
                'recommendation': '定期审阅 DMARC 聚合报告并逐步收紧执行策略。',
            })
    elif any(records.values()):
        checks.append({
            'id': 'domain-dns-inventory',
            'title': '域名基础 DNS 解析档案',
            'status': 'pass',
            'detail': f'记录 A={len(a_records)}、AAAA={len(aaaa_records)}、CNAME={len(cname_records)}、NS={len(ns_records)}、TXT={len(txt_records)}。',
            'recommendation': '定期核对公开 DNS 记录，清理不再使用的悬空 CNAME 以防子域名接管。',
        })

    available = any(records.values())
    return {
        'available': available,
        'status': 'completed' if available else 'unknown',
        'profile': 'native-domain-intel',
        'hostname': domain,
        'records': records,
        'cdn': cdn,
        'checks': checks,
        'observations': {
            'aCount': len(a_records),
            'cnameCount': len(cname_records),
            'mxCount': len(mx_records),
            'cdnDetected': cdn['detected'],
            'cdnVendor': cdn['vendor'],
            'hasSpf': bool(spf),
            'hasDmarc': bool(dmarc),
        },
        'reason': (f'域名 {domain} 被动 DNS 情报完成：A({len(a_records)}) CNAME({len(cname_records)}) MX({len(mx_records)}) TXT({len(txt_records)})'
                   + (f'，CDN：{cdn["vendor"]}' if cdn['detected'] else '') + '。') if available else f'未能查询到 {domain} 的公开 DNS 记录。',
    }
