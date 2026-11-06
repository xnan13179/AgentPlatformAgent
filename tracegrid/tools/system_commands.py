"""Portable, fixed-argument diagnostic commands using the Agent process's OS privileges."""
import ctypes
import os
import platform
import shutil
import subprocess
import tempfile

PROFILES = {
    'host_identity': ('主机与操作系统', 'Get-CimInstance Win32_OperatingSystem | Select-Object CSName,Caption,Version,OSArchitecture,LastBootUpTime | ConvertTo-Json -Compress', ['uname', '-a']),
    'network_interfaces': ('本机网卡与地址', 'Get-NetIPAddress | Select-Object InterfaceAlias,AddressFamily,IPAddress,PrefixLength,AddressState | ConvertTo-Json -Compress', ['ip', '-j', 'address', 'show']),
    'routing_table': ('本机路由表', 'Get-NetRoute -AddressFamily IPv4 | Select-Object InterfaceAlias,DestinationPrefix,NextHop,RouteMetric | ConvertTo-Json -Compress', ['ip', '-j', 'route', 'show']),
    'listening_ports': ('本机监听端口', "@(& { Get-NetTCPConnection -State Listen | Select-Object @{n='Protocol';e={'TCP'}},LocalAddress,LocalPort,OwningProcess; Get-NetUDPEndpoint | Select-Object @{n='Protocol';e={'UDP'}},LocalAddress,LocalPort,OwningProcess }) | ConvertTo-Json -Compress", ['ss', '-lntu']),
    'firewall_status': ('本机防火墙策略', 'Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction | ConvertTo-Json -Compress', ['nft', 'list', 'ruleset']),
}
OUTPUT_LIMIT = 65536


def execution_identity():
    try:
        elevated = bool(ctypes.windll.shell32.IsUserAnAdmin()) if os.name == 'nt' else os.geteuid() == 0
    except (AttributeError, OSError):
        elevated = False
    return {'os': platform.system(), 'elevated': elevated,
            'privilege': '管理员/root' if elevated else '当前普通账号',
            'policy': '继承 Agent 启动账号的权限；自动执行已注册的只读工具，不自动提权'}


def command_catalog():
    return [{'id': name, 'name': profile[0], 'readOnly': True} for name, profile in PROFILES.items()]


def execute_command(command_id):
    if command_id not in PROFILES:
        raise ValueError('未注册的诊断命令')
    title, windows, linux = PROFILES[command_id]
    system = platform.system()
    record = {'commandId': command_id, 'name': title, 'os': system, 'readOnly': True,
              'execution': execution_identity()}
    if system not in ('Windows', 'Linux'):
        return {**record, 'available': False, 'status': 'skipped', 'reason': '当前操作系统不支持此命令'}
    argv = (['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
             "$ErrorActionPreference='Stop'; $OutputEncoding=[Console]::OutputEncoding=[Text.UTF8Encoding]::new(); " + windows]
            if system == 'Windows' else linux)
    executable = shutil.which(argv[0])
    if not executable:
        return {**record, 'available': False, 'status': 'skipped', 'reason': '命令未安装：' + argv[0]}
    argv = [executable, *argv[1:]]
    # Spool output to disk rather than allowing unbounded pipes in memory. Never interpolate user text.
    with tempfile.TemporaryFile() as output:
        status, code = 'completed', None
        try:
            result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                    shell=False, timeout=15, creationflags=0x08000000 if system == 'Windows' else 0)
            code = result.returncode
            if code != 0:
                status = 'unknown'
        except subprocess.TimeoutExpired:
            status = 'timeout'
        except OSError as error:
            return {**record, 'available': False, 'status': 'skipped', 'reason': type(error).__name__}
        output.seek(0)
        raw = output.read(OUTPUT_LIMIT + 1)
    return {**record, 'available': True, 'status': status, 'argv': argv, 'exitCode': code,
            'output': raw[:OUTPUT_LIMIT].decode('utf-8-sig', errors='replace'), 'truncated': len(raw) > OUTPUT_LIMIT,
            'note': '原始命令输出，仅代表本次观察；非完整安全结论。' if status == 'completed' else '命令未完整成功，不能计为检查通过。'}
