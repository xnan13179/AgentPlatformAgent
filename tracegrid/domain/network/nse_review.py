"""Interpret exact protocol observations; absence of a match never passes an audit."""
import re


def review_scripts(result):
    records = result.get('scripts', [])
    text = '\n'.join(record.get('output', '') for record in records)
    lower = text.lower()
    concerns = []
    if re.search(r'\bstate\s*:\s*vulnerable\b|(?m:^\s*vulnerable\s*:)', lower):
        concerns.append('脚本报告漏洞检测命中；需结合补丁和服务端记录复核，未执行漏洞利用')
    for token in ('nt lm 0.12', 'smbv1', 'signing enabled but not required', 'signing disabled',
                  'diffie-hellman-group1-sha1', 'ssh-dss', 'arcfour', 'sslv3', 'tlsv1.0', 'tlsv1.1',
                  'rc4', '3des', 'des-cbc'):
        if token in lower:
            concerns.append('观测到需复核的协议或算法：' + token)
    if result.get('profile') == 'nmap_database_audit' and any(record['id'] == 'redis-info' and record.get('output', '').strip() for record in records):
        concerns.append('无配置凭据的 INFO 请求返回 Redis 信息，复核访问控制与网络边界')
    if 'error' in lower or 'timed out' in lower or not records:
        concerns.append('部分脚本未取得可判定输出，不能计为检查通过')
    detail = '\n'.join(concerns + [f"{record['id']}：{record.get('output', '')[:2500]}" for record in records])
    return ('review' if concerns and records else 'unknown'), detail or '没有适用脚本输出；本项未检查通过。'
