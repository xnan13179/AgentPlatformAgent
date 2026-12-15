"""One bounded ICMP echo per approved address; unavailable ping is an explicit unknown."""
import platform
import shutil
import subprocess


def icmp_echo(target, timeout):
    if platform.system() == 'Windows':
        from .windows_icmp import echo
        try:
            return echo(target, timeout)
        except (OSError, ValueError):
            return {'available': False, 'status': 'unknown', 'target': target, 'reply': False, 'reason': 'Windows ICMP 接口失败'}
    executable = shutil.which('ping')
    if not executable:
        return {'available': False, 'status': 'skipped', 'target': target, 'reason': '系统未提供 ping 工具'}
    if platform.system() == 'Windows':
        args = [executable, '-n', '1', '-w', str(max(100, int(timeout * 1000))), target]
    elif platform.system() == 'Darwin':
        # macOS -W is milliseconds. A 1-second floor keeps a short task timeout from expiring before the reply.
        args = [executable, '-n', '-c', '1', '-W', str(max(1000, int(timeout * 1000))), target]
    else:
        args = [executable, '-n', '-c', '1', '-W', str(max(1, int(timeout))), target]
    try:
        result = subprocess.run(args, capture_output=True, timeout=max(2, timeout + 1))
        # Windows ping may return 0 for an ICMP unreachable reply. Require an actual TTL-bearing echo reply.
        reply = result.returncode == 0 and (platform.system() != 'Windows' or b'ttl=' in result.stdout.lower())
        return {'available': True, 'status': 'completed', 'target': target, 'reply': reply,
                'reason': '收到 ICMP Echo 回复' if reply else '未取得 Echo 回复；不能据此判断主机不存在'}
    except (OSError, subprocess.TimeoutExpired):
        return {'available': False, 'status': 'unknown', 'target': target, 'reply': False, 'reason': 'ICMP 工具失败或超时'}
