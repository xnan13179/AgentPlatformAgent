"""Optional Nmap raw SYN/ACK/ICMP/UDP discovery; never silently replace with Ping-only discovery."""
import ctypes
from pathlib import Path
import os
import platform
import subprocess
import tempfile
from .nmap import parse_xml
from ..binaries import executable


def available():
    if not executable('nmap'):
        return False, '未提供 Nmap；TCP Connect 和原生设备查询独立执行'
    if platform.system() == 'Windows':
        if not ctypes.windll.shell32.IsUserAnAdmin():
            return False, '原始 SYN/ACK/ICMP/UDP 发现需要管理员权限与 Npcap；当前普通权限仍可执行 Nmap TCP Connect、ARP 解析和设备查询'
        folder = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32/Npcap'
        if not (folder / 'wpcap.dll').is_file():
            return False, '未检测到 Npcap 抓包驱动库；保留无驱动的 TCP Connect 和设备发现'
        return True, ''
    try:
        effective = next(line.split()[1] for line in Path('/proc/self/status').read_text().splitlines() if line.startswith('CapEff:'))
        if int(effective, 16) & (1 << 13): return True, ''
    except (OSError, StopIteration, ValueError):
        pass
    return False, '原始报文发现需要 CAP_NET_RAW；TCP Connect 和设备查询不受此限制'


def host_probes(scope, ports, udp_ports, timeout):
    ready, reason = available()
    if not ready: return {'available': False, 'status': 'skipped', 'hosts': [], 'reason': reason}
    with tempfile.TemporaryDirectory(prefix='tracegrid-probes-') as folder:
        output = Path(folder) / 'hosts.xml'
        args = [executable('nmap'), '-n', '-sn', '--send-ip', '-PE', '-PP', '-PM',
                '-PS' + ','.join(map(str, ports)), '-PA' + ','.join(map(str, ports)),
                '--max-rate', '128', '--max-retries', '1', '--initial-rtt-timeout', str(max(300, int(timeout * 1000))) + 'ms',
                '--max-rtt-timeout', '2000ms']
        if udp_ports: args += ['-PU' + ','.join(map(str, udp_ports))]
        args += ['-oX', str(output), scope]
        timed_out, code, diagnostic = False, None, ''
        try:
            try:
                result = subprocess.run(args, capture_output=True, timeout=180)
                code, diagnostic = result.returncode, result.stderr.decode('utf-8', 'replace')[-1200:]
            except subprocess.TimeoutExpired as error:
                timed_out, diagnostic = True, (error.stderr or b'').decode('utf-8', 'replace')[-1200:]
            if not output.is_file() or output.stat().st_size > 4 * 1024 * 1024: raise ValueError('No bounded output')
            hosts = parse_xml(output.read_text(encoding='utf-8'), scope, [], partial=timed_out or code != 0)
            hosts = [host for host in hosts if host['reason'] in ('echo-reply', 'timestamp-reply', 'address-mask-reply', 'syn-ack', 'reset', 'udp-response', 'port-unreach')]
            return {'available': True, 'status': 'partial' if timed_out or code != 0 else 'completed', 'hosts': hosts,
                    'scope': scope, 'profile': 'raw-syn-ack-icmp-udp', 'tcpPorts': ports, 'udpPorts': udp_ports,
                    'timedOut': timed_out, 'exitCode': code, 'diagnostic': diagnostic,
                    'reason': '独立 SYN/ACK、ICMP 与授权 UDP 存活发现；不依赖开放服务，不执行漏洞脚本'}
        except (OSError, ValueError, SyntaxError):
            return {'available': False, 'status': 'unknown', 'hosts': [], 'scope': scope, 'diagnostic': diagnostic, 'reason': '原始报文发现失败；保留其他路径结果'}
