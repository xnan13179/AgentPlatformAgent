"""Fixed Nmap argv, bounded XML parsing, no NSE scripts or user supplied flags."""
import ipaddress
from ..binaries import executable as resolve_binary
import subprocess
import tempfile
import math
import time
from pathlib import Path
from xml.etree import ElementTree as ET


def available():
    return bool(resolve_binary('nmap'))


def parse_xml(data, scope, ports, partial=False):
    if len(data) > 4 * 1024 * 1024 or '<!ENTITY' in data.upper():
        raise ValueError('Nmap 输出超限或包含实体声明')
    if partial:
        parser = ET.XMLPullParser(events=('start', 'end'))
        try:
            parser.feed(data)
        except ET.ParseError:
            pass
        elements, valid_root = [], False
        try:
            for event, element in parser.read_events():
                if event == 'start' and element.tag == 'nmaprun':
                    valid_root = True
                if event == 'end' and element.tag == 'host':
                    elements.append(element)
        except ET.ParseError:
            pass
        if not valid_root:
            raise ValueError('无效 Nmap XML')
    else:
        root = ET.fromstring(data)
        if root.tag != 'nmaprun':
            raise ValueError('无效 Nmap XML')
        elements = root.findall('host')
    hosts = []
    network = ipaddress.ip_network(scope)
    for host in elements:
        addr = host.find("address[@addrtype='ipv4']")
        if addr is None or ipaddress.ip_address(addr.get('addr')) not in network:
            continue
        services = []
        for item in host.findall('./ports/port'):
            port = int(item.get('portid'))
            if item.get('protocol') != 'tcp' or port not in ports:
                continue
            state, service = item.find('state'), item.find('service')
            services.append({'port': port, 'status': state.get('state') if state is not None else 'unknown',
                'service': service.get('name', '') if service is not None else '',
                'product': service.get('product', '') if service is not None else '',
                'version': service.get('version', '') if service is not None else '',
                'deviceType': service.get('devicetype', '') if service is not None else '',
                'osType': service.get('ostype', '') if service is not None else '',
                'cpe': [c.text for c in service.findall('cpe') if c.text] if service is not None else [],
                'method': service.get('method', '') if service is not None else ''})
        status = host.find('status')
        if status is not None and status.get('state') == 'up':
            reason = status.get('reason', '')
            refused = any(item.get('reason') in ('conn-refused', 'reset') and int(item.get('count', '0')) > 0
                          for item in host.findall('./ports/extraports[@state="closed"]/extrareasons'))
            # -Pn writes state=up reason=user-set even for nonexistent/fully filtered addresses.
            if reason == 'user-set' and not refused and not any(service['status'] in ('open', 'closed') for service in services):
                continue
            mac = host.find("address[@addrtype='mac']")
            names = [item.get('name') for item in host.findall('./hostnames/hostname') if item.get('name')]
            hosts.append({'ip': addr.get('addr'), 'reason': 'tcp-refused' if refused and reason == 'user-set' else reason, 'services': services, 'names': names,
                          **({'mac': mac.get('addr'), 'vendor': mac.get('vendor', '')} if mac is not None else {})})
    return hosts


def nmap_scan(scope, ports, discovery=False, timeout=.8):
    started = time.monotonic()
    executable = resolve_binary('nmap')
    if not executable:
        return {'available': False, 'status': 'skipped', 'reason': '未安装 Nmap；保留原生 TCP 观测结果', 'hosts': []}
    with tempfile.TemporaryDirectory(prefix='tracegrid-nmap-') as directory:
        output = Path(directory) / 'result.xml'
        # A /25 x 32-port block needs >=32 s at 128 probes/s even without retries.
        # A fixed 30 s host budget discards hosts before all approved ports have been tried.
        address_count = ipaddress.ip_network(scope).num_addresses
        host_budget = max(45, math.ceil(address_count * len(ports) / 128 * 2) + 10) if discovery else 45
        args = [executable, '-n', '--unprivileged', '--max-retries', '1', '--host-timeout', str(host_budget) + 's',
                '--max-rate', '128', '--min-parallelism', '128' if discovery else '32', '--max-parallelism', '128',
                '--min-hostgroup', str(min(128, ipaddress.ip_network(scope).num_addresses)), '--max-hostgroup', '128',
                '--initial-rtt-timeout', str(max(300, int(timeout * 1000))) + 'ms',
                '--max-rtt-timeout', str(max(1000, int(timeout * 1000))) + 'ms']
        # A Linux bundle may have moved after compilation; use its own service fingerprint database.
        for folder in (Path(executable).parent.parent / 'share/nmap', Path(executable).parent):
            if (folder / 'nmap-services').is_file():
                args += ['--datadir', str(folder)]
                break
        # Scan every approved address regardless of ICMP. Connect works without Npcap/raw privileges.
        args += ['-sT', '-Pn', '-p', ','.join(map(str, ports))]
        if not discovery:
            args += ['-sV', '--version-light']
        args += ['-oX', str(output), scope]
        deadline = max(60, min(180, math.ceil(ipaddress.ip_network(scope).num_addresses * len(ports) / 128 * 4) + 30)) if discovery else 60
        timed_out, stderr, code = False, '', None
        try:
            try:
                result = subprocess.run(args, capture_output=True, timeout=deadline)
                code = result.returncode
                stderr = (getattr(result, 'stderr', b'') or b'').decode('utf-8', 'replace')[-1200:]
            except subprocess.TimeoutExpired as error:
                timed_out = True
                stderr = (error.stderr or b'').decode('utf-8', 'replace')[-1200:]
            incomplete = timed_out or code != 0
            if not output.is_file() or output.stat().st_size > 4 * 1024 * 1024:
                raise ValueError('Nmap 未生成有效范围内的输出')
            data = output.read_text(encoding='utf-8')
            hosts = parse_xml(data, scope, ports, partial=incomplete)
            host_timeouts = data.count('timedout="true"')
            incomplete = incomplete or host_timeouts > 0
            return {'available': True, 'status': 'partial' if incomplete else 'completed', 'hosts': hosts,
                    'profile': 'tcp-connect-no-ping' if discovery else 'tcp-version-light',
                    'scope': scope, 'scannedPorts': ports, 'exitCode': code, 'timedOut': timed_out, 'hostTimeouts': host_timeouts,
                    'durationSeconds': round(time.monotonic() - started, 2), 'diagnostic': stderr,
                    'reason': 'Nmap 对全部授权地址执行 TCP Connect，不依赖 ICMP；仅保留开放或拒绝响应的主机' if discovery else 'Nmap 轻量服务识别'}
        except (OSError, ValueError, ET.ParseError):
            return {'available': False, 'status': 'unknown', 'reason': 'Nmap 执行失败、超时或输出无效',
                    'scope': scope, 'exitCode': code, 'timedOut': timed_out, 'diagnostic': stderr, 'hosts': []}
