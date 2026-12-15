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
from .web_audit import web_audit
from .service_audit import service_audit
from .subdomains import discover as passive_subdomain_discovery
from .domain_intel import domain_intel
from .fast_discovery import fast_port_discovery
from .fingerprint import service_fingerprint
from .js_audit import js_audit
from .auth_audit import service_auth_audit, SUPPORTED_PROTOCOLS as AUTH_AUDIT_PROTOCOLS
from .app_exposure import app_exposure_audit, catalog as app_exposure_catalog
from .dir_audit import dir_audit
from .web_posture import web_posture_audit
from .credential_audit import credential_audit
from .sdk import supports_public
from ...domain import plugins as plugin_packs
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
                       'externalAvailable': bool(ready and ident not in ('neighbor_inventory', 'neighbor_refresh', 'dns_cache', 'arp_probe', 'local_discovery', 'udp_discovery')
                                                 and (not sdk or supports_public(binary) or executable(binary))),
                       'implementation': 'project-sdk' if sdk else 'external-tool' if binary else 'python',
                       'reason': reason or ('' if ready else '未构建/安装，或当前平台不支持')})
    for item in result:
        if item['id'] == 'nuclei_checks':
            item['templates'] = catalog()
        if item['id'] == 'service_audit':
            item['protocols'] = ['Redis INFO server', 'Memcached stats', 'MongoDB listDatabases nameOnly',
                                 'Elasticsearch/OpenSearch root and cluster health', 'Docker ping and version']
            item['purpose'] = '实际验证无凭据元数据访问和认证拒绝；不读业务数据、不执行写入或管理命令。'
        if item['id'] == 'passive_subdomain_discovery':
            item['purpose'] = '聚合 22 路公开情报与可选空间测绘源（14 路免密钥 + 8 路可选 API Key）进行被动子域名收集与 IPv4 解析。'
        if item['id'] == 'domain_intel':
            item['purpose'] = '被动采集域名 A/AAAA/CNAME/MX/NS/TXT 解析记录，识别 12+ 主流 CDN/WAF 厂商并审计 SPF/DMARC 邮件防伪配置。'
        if item['id'] == 'dir_audit':
            item['purpose'] = '只读探测 54 条精选 Web 敏感目录、管理入口、API 文档、调试端点与备份文件线索，内置双基线 Soft-404 抑制。'
        if item['id'] == 'app_exposure_audit':
            item['templates'] = app_exposure_catalog()
            packed = plugin_packs.load_plugins()
            item['plugins'] = packed['plugins']
            item['pluginErrors'] = packed['errors']
            item['riskModels'] = [{'id': profile['id'], 'name': profile['name'], 'version': profile['version'],
                                   'pluginId': profile['pluginId'],
                                   'overrides': len(profile['severityOverrides'])}
                                  for profile in packed['riskProfiles']]
            item['purpose'] = f'内置 {len(item["templates"])} 条企业应用与管理控制台只读暴露核查规则（支持 config/rules/*.json 与 config/plugins/*.yaml 自定义只读规则、Soft-404 抑制）；支持按指纹自动匹配或指定 templateIds。'
        if item['id'] == 'service_auth_audit':
            item['protocols'] = list(AUTH_AUDIT_PROTOCOLS)
            item['purpose'] = '覆盖 16 类网络协议（含 Redis/Memcached/MongoDB/ZooKeeper/FTP/Telnet/VNC/SSH/SMB/RDP/WinRM/MySQL/PostgreSQL/MSSQL/Oracle/SNMP）的深度只读认证与加密姿态审计；不执行暴力破解。'
        if item['id'] == 'credential_audit':
            item['purpose'] = '默认口令与弱口令验证：仅 FTP/Redis/HTTP Basic，内置 ≤8 组固定弱口令组合、每组一次、1 秒限速，命中即停；默认关闭，需任务级显式授权；密码不保存。'
        if item['id'] == 'js_audit':
            item['purpose'] = '深度同源前端 JS 爬取、29 类敏感模式扫描、.js.map SourceMap 暴露检查、内网地址线索与 API/管理路径提取；脱敏记录，不保存原始密钥。'
        if item['id'] == 'service_fingerprint':
            item['purpose'] = '内置 130+ 企业 Web/中间件/框架/设备签名、Favicon MMH3/MD5 哈希与 TLS 证书 CN/Org 深度指纹识别。'
        if item['id'] == 'web_posture_audit':
            item['purpose'] = '同源链接与表单爬取、良性输出编码复核、详细数据库/堆栈错误回显、OPTIONS 高风险方法、现代安全头与明文/混合内容表单检查。'
    return result


class NetworkTools:
    def __init__(self, dns_gate=None):
        self.interfaces = None
        self.interface_lock = threading.Lock()
        self.resolvers = None
        self.dns_lock = threading.Lock()
        self.external = False
        self.hostname = None
        self.dns_gate = dns_gate or {'lock': threading.Lock(), 'next': 0}

    def for_run(self):
        # A task owns its target context; only the global DNS rate gate is shared.
        return NetworkTools(self.dns_gate)

    def prepare(self, request):
        # DHCP, the selected Wi-Fi and DNS may change while the Agent service keeps running.
        # Refresh for every new/resumed task; never rewrite the task's approved CIDR.
        self.external = request.get('external', False)
        self.hostname = request.get('hostname')
        self.credential_audit = request.get('credentialAudit') is True
        with self.interface_lock:
            self.interfaces = local_interfaces()['interfaces']
        with self.dns_lock:
            self.resolvers = resolvers()

    def capabilities(self):
        result = capabilities()
        if self.external:
            for item in result:
                if not item.get('externalAvailable'):
                    item.update(available=False, reason='当前工具没有可用的外网执行方式，已跳过')
                if self.hostname and item['id'] in ('nuclei_checks', 'nuclei_baseline'):
                    item.update(available=False, reason='当前 Nuclei 适配器未支持固定 IP 的域名 Host/SNI，已跳过')
        if not getattr(self, 'credential_audit', False):
            for item in result:
                if item['id'] == 'credential_audit':
                    item.update(available=False,
                                reason='任务未勾选默认口令验证授权；该工具默认关闭，不提供给智能体选择')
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
        if request.get('external') and tool in ('neighbor_inventory', 'neighbor_refresh', 'dns_cache', 'arp_probe', 'local_discovery', 'udp_discovery'):
            return {'available': False, 'status': 'skipped', 'reason': '此本地缓存或链路发现工具不适用于外网目标', 'hosts': []}
        if tool == 'passive_subdomain_discovery':
            if not request.get('external') or not request.get('hostname'):
                return {'available': False, 'status': 'skipped', 'reason': '仅对用户指定的公网域名查询公开证书记录', 'hosts': []}
            return passive_subdomain_discovery(request['hostname'], request.get('timeout', 8))
        if tool == 'domain_intel':
            if not request.get('hostname'):
                return {'available': False, 'status': 'skipped', 'reason': '仅对指定域名目标执行被动 DNS、CDN 与邮件安全情报分析', 'hosts': []}
            return domain_intel(request['hostname'], request.get('timeout', 4))
        hostname = {'hostname': request['hostname']} if request.get('hostname') else {}
        if hostname and tool in ('nuclei_checks', 'nuclei_baseline'):
            return {'available': False, 'status': 'skipped', 'target': target, 'port': ports[0],
                    'reason': '当前 Nuclei 适配器未支持固定 IP 的域名 Host/SNI，已跳过以免检查错误虚拟主机；HTTP/TLS 域名检查可独立执行'}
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
            # Keep the existing aggregate 32 PTR requests/s across independent task contexts.
            with self.dns_gate['lock']:
                time.sleep(max(0, self.dns_gate['next'] - time.monotonic()))
                self.dns_gate['next'] = time.monotonic() + 1 / 32
            return dns_ptr(target, self.resolvers, max(1, request['timeout']))
        if tool == 'udp_discovery':
            return udp_discovery(target, ports or [], request['timeout'])
        if tool == 'naabu_discovery':
            return naabu_scan(request['scope'], request['ports'], request['timeout'])
        if tool == 'zmap_discovery':
            return zmap_scan(request['scope'], ports)
        if tool == 'device_identity':
            return probe_identity(target, ports[0], request['timeout'], encrypted=request.get('scheme') == 'https' if request.get('scheme') else ports[0] in (443, 8443), **hostname)
        if tool == 'web_audit':
            return web_audit(target, ports[0], request['timeout'],
                encrypted=request.get('scheme') == 'https' if request.get('scheme') else ports[0] in (443, 8443),
                **hostname)
        if tool == 'service_audit':
            return service_audit(target, ports[0], request['timeout'], service=request.get('service', ''),
                encrypted=request.get('scheme') == 'https' if request.get('scheme') else ports[0] in (2376, 6380), **hostname)
        if tool == 'fast_port_discovery':
            return fast_port_discovery(request['scope'], request['ports'], request['timeout'], target=target)
        if tool == 'service_fingerprint':
            return service_fingerprint(target, ports or request['ports'], request['timeout'],
                scheme=request.get('scheme'), **hostname)
        if tool == 'js_audit':
            return js_audit(target, ports[0], request['timeout'],
                encrypted=request.get('scheme') == 'https' if request.get('scheme') else ports[0] in (443, 8443, 7443, 9443), **hostname)
        if tool == 'service_auth_audit':
            return service_auth_audit(target, ports[0], request['timeout'], service=request.get('service', ''),
                encrypted=request.get('scheme') == 'https' if request.get('scheme') else ports[0] in (2376, 5986, 6380), **hostname)
        if tool == 'app_exposure_audit':
            return app_exposure_audit(target, ports[0], request['timeout'],
                encrypted=request.get('scheme') == 'https' if request.get('scheme') else ports[0] in (443, 8443, 7443, 9443),
                template_ids=request.get('templateIds') or None, service_hint=request.get('service', ''), **hostname)
        if tool == 'dir_audit':
            return dir_audit(target, ports[0], request['timeout'],
                encrypted=request.get('scheme') == 'https' if request.get('scheme') else ports[0] in (443, 8443, 7443, 9443), **hostname)
        if tool == 'web_posture_audit':
            return web_posture_audit(target, ports[0], request['timeout'],
                encrypted=request.get('scheme') == 'https' if request.get('scheme') else ports[0] in (443, 8443, 7443, 9443), **hostname)
        if tool == 'nuclei_checks':
            return nuclei_checks(target, ports[0], request['timeout'], request.get('templateIds', []), request.get('scheme'))
        if tool == 'credential_audit':
            if not getattr(self, 'credential_audit', False):
                return {'available': False, 'status': 'skipped', 'target': target, 'port': ports[0] if ports else None,
                        'reason': '任务未显式授权默认口令验证；按红线不执行任何登录尝试'}
            return credential_audit(target, ports[0], request['timeout'], service=request.get('service', ''),
                encrypted=request.get('scheme') == 'https' if request.get('scheme') else ports[0] in (443, 8443), **hostname)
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
            return nse_audit(tool, target, ports[0], **hostname)
        if tool in ('http_headers', 'tls_certificate', 'ssh_banner'):
            handler = {'http_headers': http_headers, 'tls_certificate': tls_certificate, 'ssh_banner': ssh_banner}[tool]
            if tool == 'http_headers':
                return handler(target, ports[0], request['timeout'], encrypted=request.get('scheme') == 'https' if request.get('scheme') else ports[0] in (443, 8443), **hostname)
            if tool == 'tls_certificate':
                return handler(target, ports[0], request['timeout'], **hostname)
            return handler(target, ports[0], request['timeout'])
        raise ValueError('未注册原子操作')
