"""Registered read-only Windows baseline commands. No model-generated commands."""
from concurrent.futures import ThreadPoolExecutor
import json
import subprocess

COMMANDS = {
    'windows-uac': "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' | Select-Object EnableLUA | ConvertTo-Json -Compress",
    'windows-rdp': "$a=Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server';$b=Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp';[pscustomobject]@{Disabled=$a.fDenyTSConnections;NLA=$b.UserAuthentication}|ConvertTo-Json -Compress",
    'windows-smb1': "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol | ConvertTo-Json -Compress",
    'windows-guest': "Get-LocalUser | Where-Object {$_.SID.Value -match '-501$'} | Select-Object Enabled | ConvertTo-Json -Compress",
    'windows-password-policy': "Get-LocalUser | Where-Object {$_.Enabled -eq $true} | Select-Object Name,PasswordRequired | ConvertTo-Json -Compress",
    'windows-patch-recency': "$h=Get-HotFix|Where-Object {$_.InstalledOn}|Sort-Object InstalledOn -Descending|Select-Object -First 1; if($h){[pscustomobject]@{HotFixID=$h.HotFixID;AgeDays=[int]((Get-Date)-$h.InstalledOn).TotalDays}|ConvertTo-Json -Compress}",
    'windows-update-service': "Get-CimInstance Win32_Service -Filter \"Name='wuauserv'\" | Select-Object StartMode,State | ConvertTo-Json -Compress",
    'windows-bitlocker': "Get-BitLockerVolume -MountPoint $env:SystemDrive | Select-Object MountPoint,@{Name='ProtectionStatus';Expression={$_.ProtectionStatus.ToString()}} | ConvertTo-Json -Compress",
    'windows-script-logging': "Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -ErrorAction Stop | Select-Object EnableScriptBlockLogging | ConvertTo-Json -Compress",
}


def collect_one(item):
    check, command = item
    try:
        result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', command],
                                capture_output=True, text=True, timeout=20, creationflags=0x08000000)
        if result.returncode:
            raise ValueError('unavailable')
        raw = json.loads(result.stdout.lstrip('\ufeff') or 'null')
        if raw is None:
            raise ValueError('empty')
        return {'check': check, 'available': True, 'raw': raw}
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {'check': check, 'available': False, 'reason': '命令或策略不可用、权限不足、超时或没有有效记录'}


def windows_baseline(checks=None):
    with ThreadPoolExecutor(max_workers=3) as pool:
        return list(pool.map(collect_one, [(key, value) for key, value in COMMANDS.items() if checks is None or key in checks]))
