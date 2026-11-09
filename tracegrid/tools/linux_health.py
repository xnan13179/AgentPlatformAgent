"""Read-only Linux observations with no shell or privilege escalation."""
import json
import os
import shutil
import subprocess


def linux_health(checks=None):
    records = []
    sshd = shutil.which('sshd') or next((path for path in ('/usr/sbin/sshd', '/sbin/sshd') if os.path.isfile(path)), None)
    try:
        if checks is not None and 'linux-ssh' not in checks:
            raise OSError()
        if not sshd:
            raise OSError()
        result = subprocess.run([sshd, '-T'], capture_output=True, text=True, timeout=15)
        if result.returncode:
            raise OSError()
        values = dict(line.split(None, 1) for line in result.stdout.splitlines() if ' ' in line)
        raw = {key: values.get(key) for key in ('permitrootlogin', 'passwordauthentication', 'pubkeyauthentication')}
        records.append({'check': 'linux-ssh', 'available': True, 'raw': raw})
    except (OSError, ValueError, subprocess.TimeoutExpired):
        records.append({'check': 'linux-ssh', 'available': False, 'reason': 'sshd 未安装、无读取权限或有效配置获取失败'})
    nft = shutil.which('nft')
    try:
        if checks is not None and 'linux-firewall' not in checks:
            raise OSError()
        if not nft:
            raise OSError()
        result = subprocess.run([nft, '--json', 'list', 'ruleset'], capture_output=True, text=True, timeout=15)
        if result.returncode:
            raise OSError()
        parsed = json.loads(result.stdout)
        chains = [entry['chain'] for entry in parsed.get('nftables', [])
                  if entry.get('chain', {}).get('hook') == 'input']
        raw = {'inputChains': [{key: chain.get(key) for key in ('family', 'table', 'name', 'policy')} for chain in chains]}
        records.append({'check': 'linux-firewall', 'available': True, 'raw': raw})
    except (OSError, ValueError, subprocess.TimeoutExpired):
        records.append({'check': 'linux-firewall', 'available': False, 'reason': 'nftables 未安装、权限不足或规则集读取失败；未判断其他防火墙'})
    return [record for record in records if checks is None or record['check'] in checks]
