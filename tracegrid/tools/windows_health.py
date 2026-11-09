"""Read-only native Windows checks. All commands are constants, never model text."""
import json
import platform
import subprocess

COMMANDS = {
    'firewall-profiles': "Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name,@{Name='Enabled';Expression={$_.Enabled.ToString()}} | ConvertTo-Json -Compress",
    'defender-state': "Get-MpComputerStatus | Select-Object AMRunningMode,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge | ConvertTo-Json -Compress",
}


def windows_health(checks=None):
    commands = {key: value for key, value in COMMANDS.items() if checks is None or key in checks}
    if platform.system() != 'Windows':
        return [{'check': check, 'available': False, 'reason': '当前平台不是 Windows'} for check in commands]
    results = []
    for check, command in commands.items():
        try:
            result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', command],
                                    capture_output=True, text=True, timeout=20, creationflags=0x08000000)
            if result.returncode:
                raise ValueError('unavailable')
            raw = json.loads(result.stdout.lstrip('\ufeff') or 'null')
            if raw is None:
                raise ValueError('empty')
            results.append({'check': check, 'available': True, 'raw': raw})
        except (OSError, ValueError, subprocess.TimeoutExpired):
            results.append({'check': check, 'available': False, 'reason': '工具不可用、超时或读取权限不足'})
    return results
