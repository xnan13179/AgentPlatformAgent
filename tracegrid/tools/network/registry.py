from ..binaries import executable
from .port_scanners import naabu_scan, zmap_scan, zmap_ready
from .nuclei import nuclei_baseline, nuclei_checks
from .device_identity import probe_identity
from .template_catalog import catalog
from .icmp import icmp_echo
from .neighbors import neighbor_inventory
from .arp import arp_probe, available as arp_available
from .udp_discovery import udp_discovery
from .local_discovery import local_discovery
from .dns_inventory import dns_cache, dns_ptr, resolvers
from .host_probes import host_probes, available as host_probes_available
from ..interfaces import local_interfaces
from .nmap import nmap_scan
from .nse import nse_audit, PROFILES
from .verification import verify_response
from .services import http_headers, tls_certificate, ssh_banner
import ipaddress
import platform
import threading
import time
from ..tcp import check_target
from ...domain.network.plan import SPECS


def capabilities():
    result = []
    for ident, (module, name) in SPECS.items():
        binary = 'nmap' if ident.startswith('nmap_') else 'naabu' if ident == 'naabu_discovery' else 'nuclei' if ident in ('nuclei_baseline', 'nuclei_checks') else 'zmap' if ident == 'zmap_discovery' else 'ping' if ident == 'icmp_echo' else None
        sdk = executable('tracegrid-' + binary + '-sdk') if binary in ('naabu', 'nuclei') else None
        ready = True if ident == 'icmp_echo' and platform.system() == 'Windows' else zmap_ready() if binary == 'zmap' else bool(sdk or executable(binary)) if binary else True
        reason = ''
        if ident == 'arp_probe':
            ready, reason = arp_available()
        if ident == 'nmap_host_probes':
            ready, reason = host_probes_available()
        if ident == 'dns_cache' and platform.system() != 'Windows':
            ready, reason = False, '当前平台未提供统一 DNS 缓存接口；PTR 查询独立执行'
        result.append({'id': ident, 'module': module, 'name': name, 'available': ready,
                       'implementation': 'project-sdk' if sdk else 'external-tool' if binary else 'python',
                       'reason': reason or ('' if ready else '未构建/安装，或当前平台不支持')})
    for item in result:
        if item['id'] == 'nuclei_checks':
            item['templates'] = catalog()
    return result


class NetworkTools:
    def __init__(self):
        self.interfaces = None
        self.interface_lock = threading.Lock()
        self.resolvers = None
        self.dns_lock = threading.Lock()
        self.next_dns_query = 0

    def prepare(self, request):
        # DHCP, the selected Wi-Fi and DNS may change while the Agent service keeps running.
        # Refresh for every new/resumed task; never rewrite the task's approved CIDR.
        with self.interface_lock:
            self.interfaces = local_interfaces()['interfaces']
        with self.dns_lock:
            self.resolvers = resolvers()

    def capabilities(self):
        result = capabilities()
        with self.dns_lock:
            if self.resolvers is None: self.resolvers = resolvers()
        if not self.resolvers:
            for item in result:
                if item['id'] == 'dns_ptr': item.update(available=False, reason='没有可读取的 IPv4 DNS 解析器；PTR 未执行')
        return result

    def execute(self, tool, request, target=None, ports=None):
        if target and ipaddress.ip_address(target) not in ipaddress.ip_network(request['scope']):
            raise ValueError('目标超出授权范围')
        approved_ports = request.get('udpPorts', []) if tool in ('udp_discovery', 'local_discovery') else request['ports']
        if ports and any(port not in approved_ports for port in ports):
            raise ValueError('端口超出授权范围')
        if tool in ('neighbor_inventory', 'neighbor_refresh'):
            return neighbor_inventory(request['scope'])
        if tool in ('arp_probe', 'local_discovery'):
            with self.interface_lock:
                if self.interfaces is None:
                    self.interfaces = local_interfaces()['interfaces']
            if tool == 'local_discovery':
                return local_discovery(request['scope'], self.interfaces, request.get('udpPorts', []))
            return arp_probe(target, request['timeout'], self.interfaces)
        if tool == 'dns_cache':
            return dns_cache(request['scope'])
        if tool == 'dns_ptr':
            with self.dns_lock:
                if self.resolvers is None: self.resolvers = resolvers()
                # Limit the whole shared registry to 32 PTR requests/s, including concurrent tasks.
                time.sleep(max(0, self.next_dns_query - time.monotonic()))
                self.next_dns_query = time.monotonic() + 1 / 32
            return dns_ptr(target, self.resolvers, max(1, request['timeout']))
        if tool == 'udp_discovery':
            return udp_discovery(target, ports or [], request['timeout'])
        if tool == 'naabu_discovery':
            return naabu_scan(request['scope'], request['ports'], request['timeout'])
        if tool == 'zmap_discovery':
            return zmap_scan(request['scope'], ports)
        if tool == 'device_identity':
            return probe_identity(target, ports[0], request['timeout'], encrypted=request.get('scheme') == 'https' or ports[0] in (443, 8443))
        if tool == 'nuclei_checks':
            return nuclei_checks(target, ports[0], request['timeout'], request.get('templateIds', []), request.get('scheme'))
        if tool == 'nuclei_baseline':
            return nuclei_baseline(target, ports[0], request['timeout'])
        if tool == 'icmp_echo':
            return icmp_echo(target, request['timeout'])
        if tool == 'nmap_discovery':
            return nmap_scan(request['scope'], request['ports'], discovery=True, timeout=request['timeout'])
        if tool == 'nmap_host_probes':
            return host_probes(request['scope'], request['ports'], request.get('udpPorts', []), request['timeout'])
        if tool == 'tcp_connect':
            return {'available': True, 'status': 'completed', **check_target(target, request['ports'], request['timeout'])}
        if tool == 'response_verify':
            return verify_response(target, request)
        if tool == 'nmap_services':
            return nmap_scan(target + '/32', ports)
        if tool in PROFILES:
            return nse_audit(tool, target, ports[0])
        if tool in ('http_headers', 'tls_certificate', 'ssh_banner'):
            handler = {'http_headers': http_headers, 'tls_certificate': tls_certificate, 'ssh_banner': ssh_banner}[tool]
            if tool == 'http_headers':
                return handler(target, ports[0], request['timeout'], encrypted=ports[0] in (443, 8443))
            return handler(target, ports[0], request['timeout'])
        raise ValueError('未注册原子操作')
