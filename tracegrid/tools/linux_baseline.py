"""Linux baseline observations with no password hashes, sudo or shell commands."""
from pathlib import Path
import shutil
import stat
import subprocess

SYSCTLS = {
    'linux-aslr': '/proc/sys/kernel/randomize_va_space',
    'linux-ptrace': '/proc/sys/kernel/yama/ptrace_scope',
    'linux-kernel-pointers': '/proc/sys/kernel/kptr_restrict',
    'linux-kernel-logs': '/proc/sys/kernel/dmesg_restrict',
    'linux-syn-cookies': '/proc/sys/net/ipv4/tcp_syncookies',
    'linux-icmp-redirects': '/proc/sys/net/ipv4/conf/all/accept_redirects',
    'linux-ip-forward': '/proc/sys/net/ipv4/ip_forward',
}
FILES = {'linux-shadow-permissions': '/etc/shadow', 'linux-passwd-permissions': '/etc/passwd',
         'linux-sudoers-permissions': '/etc/sudoers', 'linux-sshd-permissions': '/etc/ssh/sshd_config'}


def linux_baseline(checks=None):
    records = []
    for check, path in SYSCTLS.items():
        if checks is not None and check not in checks:
            continue
        try:
            value = int(Path(path).read_text().strip())
            records.append({'check': check, 'available': True, 'raw': {'path': path, 'value': value}})
        except (OSError, ValueError):
            records.append({'check': check, 'available': False, 'reason': '内核参数不存在或无法读取'})
    for check, path in FILES.items():
        if checks is not None and check not in checks:
            continue
        try:
            info = Path(path).stat()  # Metadata only: /etc/shadow contents are never read.
            records.append({'check': check, 'available': True, 'raw': {
                'path': path, 'mode': stat.S_IMODE(info.st_mode), 'uid': info.st_uid, 'gid': info.st_gid}})
        except OSError:
            records.append({'check': check, 'available': False, 'reason': '文件不存在或无读取元数据权限'})
    try:
        if checks is not None and 'linux-root-accounts' not in checks:
            raise OSError()
        import pwd
        accounts = [user.pw_name for user in pwd.getpwall() if user.pw_uid == 0]
        records.append({'check': 'linux-root-accounts', 'available': True, 'raw': {'uidZeroAccounts': accounts}})
    except (ImportError, OSError):
        records.append({'check': 'linux-root-accounts', 'available': False, 'reason': '本机账号清单读取失败'})
    ss = shutil.which('ss')
    try:
        if checks is not None and 'linux-listening-services' not in checks:
            raise OSError()
        if not ss:
            raise OSError()
        result = subprocess.run([ss, '-H', '-lnt'], capture_output=True, text=True, timeout=10)
        if result.returncode:
            raise OSError()
        listeners = []
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 5:
                address, _, port = parts[3].rpartition(':')
                if port.isdigit():
                    listeners.append({'address': address.strip('[]'), 'port': int(port)})
        records.append({'check': 'linux-listening-services', 'available': True, 'raw': {'listeners': listeners[:256]}})
    except (OSError, ValueError, subprocess.TimeoutExpired):
        records.append({'check': 'linux-listening-services', 'available': False, 'reason': '无法读取 TCP 监听端口'})
    return [record for record in records if checks is None or record['check'] in checks]
