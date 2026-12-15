"""Native deep TCP protocol, banner, HTTP title, Favicon hash, TLS cert, and enterprise Web/middleware fingerprint engine.

Assimilates multi-layer port, banner, HTTP header, HTML signature, Favicon MMH3/MD5 hash,
and TLS certificate metadata matching directly into TraceGrid with zero external binary dependencies.
"""
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import re
import socket
import struct
from .services import http_connection

_WEB_SIGNATURES = (
    # Enterprise Frameworks & Web Servers
    ('Spring Boot', re.compile(r'whitelabel error page|spring\s*boot|/actuator', re.I)),
    ('Swagger UI', re.compile(r'swagger-ui|swagger ui|openapi["\']?\s*:', re.I)),
    ('Knife4j', re.compile(r'knife4j|doc\.html.*swagger', re.I)),
    ('Alibaba Druid', re.compile(r'druid stat|alibaba druid|/druid/index\.html', re.I)),
    ('Apache Tomcat', re.compile(r'apache tomcat|apache-coyote|tomcat web application manager', re.I)),
    ('Apache Shiro', re.compile(r'rememberme=deleteme|apache shiro', re.I)),
    ('Apache Struts', re.compile(r'struts2|org\.apache\.struts|\.action\b', re.I)),
    ('WebLogic', re.compile(r'weblogic server|x-powered-by:.*servlet|hypertext transfer protocol.*weblogic', re.I)),
    ('WebSphere', re.compile(r'websphere|ibm_http_server|wsat', re.I)),
    ('JBoss / WildFly', re.compile(r'jboss|wildfly|undertow', re.I)),
    ('GlassFish', re.compile(r'glassfish server|payara server', re.I)),
    ('Jetty', re.compile(r'server:\s*jetty|powered by jetty', re.I)),
    ('Resin', re.compile(r'server:\s*resin|caucho', re.I)),
    ('Nginx', re.compile(r'server:\s*nginx|\bnginx/\d', re.I)),
    ('Tengine', re.compile(r'server:\s*tengine', re.I)),
    ('OpenResty', re.compile(r'openresty', re.I)),
    ('Apache HTTP', re.compile(r'server:\s*apache(?!/tomcat)|apache/\d', re.I)),
    ('Microsoft IIS', re.compile(r'microsoft-iis|x-aspnet-version', re.I)),
    ('Caddy', re.compile(r'server:\s*caddy', re.I)),
    ('Traefik', re.compile(r'traefik|404 page not found.*traefik', re.I)),
    ('Envoy Proxy', re.compile(r'server:\s*envoy|x-envoy-upstream', re.I)),
    ('HAProxy', re.compile(r'haproxy|statistics report for haproxy', re.I)),
    ('Kong Gateway', re.compile(r'server:\s*kong|x-kong-proxy-latency', re.I)),
    ('APISIX', re.compile(r'server:\s*apisix|apache apisix', re.I)),
    ('Varnish', re.compile(r'x-varnish|via:.*varnish', re.I)),
    ('Cloudflare', re.compile(r'server:\s*cloudflare|cf-ray:', re.I)),
    ('PHP', re.compile(r'x-powered-by:.*php|phpsessid|phpinfo\(\)', re.I)),
    ('ThinkPHP', re.compile(r'thinkphp|think_template', re.I)),
    ('Laravel', re.compile(r'laravel_session|xsrf-token', re.I)),
    ('Symfony', re.compile(r'symfony|_sf2_attributes', re.I)),
    ('Django', re.compile(r'csrfmiddlewaretoken|django', re.I)),
    ('Flask / Werkzeug', re.compile(r'werkzeug|flask', re.I)),
    ('FastAPI', re.compile(r'fastapi|/openapi\.json.*swagger', re.I)),
    ('Tornado', re.compile(r'server:\s*tornadoserver', re.I)),
    ('Express / Node.js', re.compile(r'x-powered-by:\s*express|connect\.sid', re.I)),
    ('Next.js', re.compile(r'__next_data__|x-powered-by:\s*next\.js', re.I)),
    ('Nuxt.js', re.compile(r'__nuxt__|window\.__nuxt__', re.I)),
    ('Ruby on Rails', re.compile(r'x-runtime:|_rails_session|csrf-param.*authenticity_token', re.I)),
    ('ASP.NET', re.compile(r'asp\.net|__viewstate|aspsessionid|x-aspnetmvc-version', re.I)),
    # DevOps, Observability, CI/CD & Cloud Native
    ('Grafana', re.compile(r'grafana|grafanabootdata', re.I)),
    ('Jenkins', re.compile(r'x-jenkins|hudson|jenkins', re.I)),
    ('GitLab', re.compile(r'gitlab|_gitlab_session', re.I)),
    ('Gitea', re.compile(r'gitea|i_like_gitea', re.I)),
    ('Gogs', re.compile(r'i_like_gogits|gogs', re.I)),
    ('Atlassian Jira', re.compile(r'atlassian jira|x-asessionid|x-seraph-loginreason', re.I)),
    ('Atlassian Confluence', re.compile(r'atlassian confluence|x-confluence-request-time', re.I)),
    ('Atlassian Bitbucket', re.compile(r'atlassian bitbucket|bitbucket server', re.I)),
    ('Nacos', re.compile(r'\bnacos\b|nacos-console', re.I)),
    ('Apollo Config', re.compile(r'apollo-portal|ctrip.*apollo', re.I)),
    ('Eureka', re.compile(r'eureka|instances currently registered with eureka', re.I)),
    ('Sentinel Dashboard', re.compile(r'sentinel dashboard|sentinel 控制台', re.I)),
    ('XXL-JOB', re.compile(r'xxl-job|分布式任务调度平台', re.I)),
    ('Apache DolphinScheduler', re.compile(r'dolphinscheduler|海豚调度', re.I)),
    ('Apache Airflow', re.compile(r'apache airflow|airflow_session', re.I)),
    ('Kibana', re.compile(r'kbn-name|kbn-xpack|kibana', re.I)),
    ('Elasticsearch', re.compile(r'you know, for search|"cluster_name"', re.I)),
    ('Logstash', re.compile(r'"pipeline".*"logstash"|"logstash"', re.I)),
    ('SkyWalking', re.compile(r'skywalking', re.I)),
    ('Jaeger', re.compile(r'jaeger ui|jaeger-ui', re.I)),
    ('Zipkin', re.compile(r'zipkin', re.I)),
    ('Prometheus', re.compile(r'prometheus time series|prometheus', re.I)),
    ('Alertmanager', re.compile(r'alertmanager', re.I)),
    ('Zabbix', re.compile(r'zabbix|zbx_session', re.I)),
    ('Nagios', re.compile(r'nagios core|nagios xi', re.I)),
    ('JumpServer', re.compile(r'jumpserver|堡垒机', re.I)),
    ('Harbor', re.compile(r'harbor|vmware harbor', re.I)),
    ('Docker Registry', re.compile(r'docker-distribution-api-version', re.I)),
    ('MinIO', re.compile(r'minio console|x-amz-request-id.*minio|server:\s*minio', re.I)),
    ('RabbitMQ Management', re.compile(r'rabbitmq management', re.I)),
    ('Apache ActiveMQ', re.compile(r'apache activemq|activemq web console', re.I)),
    ('Apache RocketMQ', re.compile(r'rocketmq-console|rocketmq dashboard', re.I)),
    ('Kafka UI', re.compile(r'kafka-ui|kafka eagle|cmak', re.I)),
    ('Consul', re.compile(r'consul by hashicorp|/ui/dc', re.I)),
    ('Etcd', re.compile(r'etcdserver|etcd_version', re.I)),
    ('HashiCorp Vault', re.compile(r'vault-ui|hashicorp vault', re.I)),
    ('Portainer', re.compile(r'portainer', re.I)),
    ('Rancher', re.compile(r'rancher|x-rancher-version', re.I)),
    ('Kubernetes API', re.compile(r'"apiversion":\s*"v1"|kubernetes', re.I)),
    ('Kuboard', re.compile(r'kuboard', re.I)),
    ('Argo CD', re.compile(r'argo cd|argocd', re.I)),
    ('SonarQube', re.compile(r'sonarqube', re.I)),
    ('Nexus Repository', re.compile(r'nexus repository manager|server:\s*nexus', re.I)),
    ('JFrog Artifactory', re.compile(r'artifactory|x-jfrog-version', re.I)),
    ('Sentry', re.compile(r'sentry|x-sentry-id', re.I)),
    ('Hadoop / YARN', re.compile(r'hadoop|namenode|all applications.*yarn', re.I)),
    ('Apache Spark', re.compile(r'spark master|spark worker', re.I)),
    ('Apache Flink', re.compile(r'apache flink web dashboard', re.I)),
    ('Apache Solr', re.compile(r'solr admin|apache solr', re.I)),
    ('Jupyter Notebook', re.compile(r'jupyter notebook|jupyterlab|_xsrf.*jupyter', re.I)),
    ('phpMyAdmin', re.compile(r'phpmyadmin|pma_username', re.I)),
    ('Adminer', re.compile(r'adminer|login to adminer', re.I)),
    ('GraphQL', re.compile(r'graphiql|graphql playground', re.I)),
    # Enterprise OA, ERP, BI, CMS & Business Systems
    ('RuoYi', re.compile(r'ruoyi|若依管理系统', re.I)),
    ('JeecgBoot', re.compile(r'jeecg-boot|jeecgboot', re.I)),
    ('FineReport', re.compile(r'finereport|帆软报表|webroot/decision', re.I)),
    ('FineBI', re.compile(r'finebi|帆软商业智能', re.I)),
    ('Seeyon OA', re.compile(r'seeyon|致远互联|a8-v5|a6-v5', re.I)),
    ('Weaver OA', re.compile(r'weaver|泛微|ecology|e-office', re.I)),
    ('Landray OA', re.compile(r'landray|蓝凌|ekp', re.I)),
    ('Tongda OA', re.compile(r'tongda|通达oa|ispirit', re.I)),
    ('Yonyou NC/U8', re.compile(r'yonyou|用友|ufida|nccloud', re.I)),
    ('Kingdee EAS/K3', re.compile(r'kingdee|金蝶', re.I)),
    ('Zentao', re.compile(r'zentao|禅道|zentaosid', re.I)),
    ('Metersphere', re.compile(r'metersphere', re.I)),
    ('YApi', re.compile(r'yapi|高效、易用、功能强大的api管理平台', re.I)),
    ('WordPress', re.compile(r'wp-content|wp-includes|wordpress', re.I)),
    ('Drupal', re.compile(r'drupal|x-drupal-cache', re.I)),
    ('Joomla', re.compile(r'joomla|/media/system/js/', re.I)),
    ('Discuz!', re.compile(r'discuz!|comsenz', re.I)),
    ('DedeCMS', re.compile(r'dedecms|织梦', re.I)),
    ('Magento', re.compile(r'magento|mage/cookies', re.I)),
    ('Odoo', re.compile(r'odoo|openerp', re.I)),
    ('Nextcloud / OwnCloud', re.compile(r'nextcloud|owncloud', re.I)),
    # Network, Security Appliances & Video/IoT
    ('Hikvision', re.compile(r'hikvision|doc/page/login\.asp|webs/hikvision', re.I)),
    ('Dahua', re.compile(r'dahua|dss|dh-web', re.I)),
    ('Ruijie', re.compile(r'ruijie|锐捷|rg-uac|smartweb', re.I)),
    ('Sangfor', re.compile(r'sangfor|深信服|edr|ssl vpn', re.I)),
    ('Huawei Device', re.compile(r'huawei|usg|eSight|fusioncompute', re.I)),
    ('H3C Device', re.compile(r'\bh3c\b|imc|comware', re.I)),
    ('Cisco Device', re.compile(r'cisco|asdm|anyconnect|ios-xe', re.I)),
    ('Fortinet FortiGate', re.compile(r'fortigate|fortios|fgt_lang', re.I)),
    ('Palo Alto PAN-OS', re.compile(r'globalprotect|pan-os|palo alto networks', re.I)),
    ('F5 BIG-IP', re.compile(r'big-ip|bigipserver|f5 networks', re.I)),
    ('Citrix NetScaler', re.compile(r'citrix|netscaler|nsc_aaaa', re.I)),
    ('VMware vCenter / ESXi', re.compile(r'vmware esxi|vcenter server|vsphere', re.I)),
    ('MikroTik RouterOS', re.compile(r'routeros|mikrotik', re.I)),
    ('OpenWrt / LuCI', re.compile(r'openwrt|luci', re.I)),
    ('Zimbra', re.compile(r'zimbra|zm_test', re.I)),
    ('Microsoft Exchange', re.compile(r'outlook web app|/owa/auth|x-owa-version', re.I)),
    # Frontend SPA
    ('Vue.js', re.compile(r'__vue__|vue\.runtime|id="app".*chunk-vendors', re.I)),
    ('React', re.compile(r'data-reactroot|__react|react-dom', re.I)),
    ('Angular', re.compile(r'ng-version|ng-app', re.I)),
    ('Element UI', re.compile(r'element-ui|el-button', re.I)),
    ('Ant Design', re.compile(r'ant-design|ant-layout', re.I)),
)

# Standard Shodan/FOFA/enterprise Favicon MurmurHash3-32 (of base64-encoded favicon) & MD5 lookup
_FAVICON_MMH3 = {
    116323821: 'Spring Boot',
    -297069493: 'Spring Boot',
    81586312: 'Jenkins',
    1278323681: 'GitLab',
    516963061: 'GitLab',
    -1507567067: 'Grafana',
    -247388890: 'Grafana',
    -1205024243: 'Apache Tomcat',
    -297069492: 'Apache Tomcat',
    1331658149: 'Atlassian Jira',
    -305179312: 'Atlassian Confluence',
    1024886921: 'Nacos',
    -1437701105: 'Kibana',
    -759754217: 'Kibana',
    892512951: 'Zabbix',
    -1812028632: 'Prometheus',
    -1166125415: 'Harbor',
    -1424234268: 'MinIO',
    -1588080585: 'VMware vCenter / ESXi',
    1485257654: 'VMware vCenter / ESXi',
    999357577: 'Hikvision',
    -1616143106: 'Dahua',
    -1234001483: 'Fortinet FortiGate',
    945408572: 'Fortinet FortiGate',
    -1139729632: 'Sangfor',
    -1840324437: 'Ruijie',
    1105368696: 'WebLogic',
    -1467879184: 'RuoYi',
    -1748008888: 'Swagger UI',
    1768726119: 'Portainer',
    -1293291507: 'SonarQube',
    -68274762: 'RabbitMQ Management',
    -1695547840: 'phpMyAdmin',
    1362780597: 'WordPress',
    -1510343536: 'JumpServer',
    -1571472432: 'FineReport',
    1165838194: 'Weaver OA',
    -1960839856: 'Seeyon OA',
}

_BANNER_SIGNATURES = (
    ('ssh', re.compile(r'^SSH-[\d.]+-([^\r\n]+)', re.I)),
    ('ftp', re.compile(r'^220[- ].*(ftp|filezilla|vsftpd|proftpd|pure-ftpd|serv-u)', re.I)),
    ('smtp', re.compile(r'^220[- ].*(smtp|esmtp|postfix|exim|sendmail|exchange)', re.I)),
    ('pop3', re.compile(r'^\+OK\b', re.I)),
    ('imap', re.compile(r'^\* OK.*IMAP', re.I)),
    ('redis', re.compile(r'^\+PONG|^-NOAUTH|^-ERR|redis_version', re.I)),
    ('memcached', re.compile(r'^VERSION\s+[\d.]+', re.I)),
    ('zookeeper', re.compile(r'^imok\b', re.I)),
    ('mysql', re.compile(r'mysql|mariadb', re.I)),
    ('vnc', re.compile(r'^RFB \d{3}\.\d{3}', re.I)),
    ('amqp', re.compile(r'^AMQP', re.I)),
    ('activemq', re.compile(r'ActiveMQ', re.I)),
    ('http', re.compile(r'^HTTP/1\.[01]\s+\d{3}', re.I)),
)

_PORT_DEFAULTS = {
    21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 80: 'http', 110: 'pop3',
    139: 'netbios-ssn', 143: 'imap', 161: 'snmp', 389: 'ldap', 443: 'https', 445: 'smb',
    1433: 'mssql', 1521: 'oracle', 2181: 'zookeeper', 2375: 'docker', 2376: 'docker-tls',
    2379: 'etcd', 3306: 'mysql', 3389: 'rdp', 5432: 'postgresql', 5672: 'amqp',
    5900: 'vnc', 5901: 'vnc', 5985: 'winrm', 5986: 'winrm-tls', 6379: 'redis',
    6380: 'redis-tls', 6443: 'kubernetes', 8080: 'http', 8443: 'https', 8500: 'consul',
    8848: 'nacos', 9000: 'http', 9090: 'prometheus', 9200: 'elasticsearch',
    11211: 'memcached', 15672: 'rabbitmq-http', 27017: 'mongodb', 61616: 'activemq',
}

_WEB_PORTS = {
    80, 81, 443, 631, 3000, 5000, 5001, 5601, 5984, 7001, 7002, 7443, 7474,
    8000, 8001, 8008, 8069, 8080, 8081, 8082, 8083, 8085, 8086, 8088, 8090,
    8091, 8096, 8123, 8161, 8181, 8200, 8443, 8500, 8787, 8848, 8880, 8888,
    8983, 9000, 9001, 9080, 9090, 9091, 9200, 9443, 9600, 10000, 10250, 10443,
    15672, 16010, 18080, 28017, 50070,
}


def mmh3_32(data):
    """Pure-Python signed 32-bit MurmurHash3 (seed=0), compatible with Shodan/FOFA favicon hashes."""
    c1, c2 = 0xcc9e2d51, 0x1b873593
    h1 = 0
    length = len(data)
    nblocks = length // 4
    for i in range(nblocks):
        k1 = struct.unpack_from('<I', data, i * 4)[0]
        k1 = (k1 * c1) & 0xffffffff
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xffffffff
        k1 = (k1 * c2) & 0xffffffff
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xffffffff
        h1 = (h1 * 5 + 0xe6546b64) & 0xffffffff
    tail = data[nblocks * 4:]
    k1 = 0
    if len(tail) == 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xffffffff
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xffffffff
        k1 = (k1 * c2) & 0xffffffff
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85ebca6b) & 0xffffffff
    h1 ^= h1 >> 13
    h1 = (h1 * 0xc2b2ae35) & 0xffffffff
    h1 ^= h1 >> 16
    return h1 - 0x100000000 if h1 & 0x80000000 else h1


def _extract_der_cert_hints(der_bytes):
    """Extract Subject CN / Organization printable strings from X.509 DER bytes without private APIs."""
    if not der_bytes:
        return {}
    hints = {}
    for label, oid in (('commonName', b'\x06\x03\x55\x04\x03'), ('organization', b'\x06\x03\x55\x04\x0a')):
        values = []
        pos = 0
        while True:
            idx = der_bytes.find(oid, pos)
            if idx < 0 or idx + len(oid) + 2 >= len(der_bytes):
                break
            pos = idx + len(oid)
            tag = der_bytes[pos]
            if tag in (0x0c, 0x13, 0x16, 0x1e):  # UTF8String, PrintableString, IA5String, BMPString
                slen = der_bytes[pos + 1]
                if slen < 0x80 and pos + 2 + slen <= len(der_bytes):
                    raw = der_bytes[pos + 2:pos + 2 + slen]
                    text = raw.decode('utf-16-be' if tag == 0x1e else 'utf-8', 'replace').strip()
                    if text and text not in values:
                        values.append(text[:120])
        if values:
            hints[label] = values[-1]  # Subject appears after Issuer in standard X.509 TBSCertificate
    return hints


def _favicon_probe(target, port, timeout, encrypted, hostname):
    conn = http_connection(target, port, max(0.8, min(float(timeout), 2.0)), encrypted, hostname, verify=False)
    try:
        conn.request('GET', '/favicon.ico', headers={
            'User-Agent': 'TraceGrid-Fingerprint/2',
            'Connection': 'close',
            'Accept-Encoding': 'identity',
        })
        resp = conn.getresponse()
        if resp.status != 200:
            return None
        icon = resp.read(65537)
        if not icon or len(icon) > 65536:
            return None
        ctype = (resp.getheader('Content-Type') or '').lower()
        if 'text/html' in ctype:
            return None
        b64 = base64.encodebytes(icon)
        h_mmh3 = mmh3_32(b64)
        h_md5 = hashlib.md5(icon).hexdigest()
        return {'mmh3': h_mmh3, 'md5': h_md5, 'app': _FAVICON_MMH3.get(h_mmh3, '')}
    except Exception:
        return None
    finally:
        conn.close()


def _http_probe(target, port, timeout, encrypted, hostname):
    conn = http_connection(target, port, max(1.0, min(float(timeout), 3.0)), encrypted, hostname, verify=False)
    cert_hints = {}
    try:
        conn.request('GET', '/', headers={
            'User-Agent': 'TraceGrid-Fingerprint/2',
            'Connection': 'close',
            'Accept-Encoding': 'identity',
        })
        resp = conn.getresponse()
        if encrypted and getattr(conn, 'sock', None) is not None and hasattr(conn.sock, 'getpeercert'):
            try:
                cert_hints = _extract_der_cert_hints(conn.sock.getpeercert(binary_form=True))
            except Exception:
                cert_hints = {}
        body = resp.read(32768).decode('utf-8', 'replace')
        raw_headers = '\n'.join(f'{k}: {v}' for k, v in resp.getheaders())
        headers = {k.lower(): v[:256] for k, v in resp.getheaders()}
        title_match = re.search(r'<title[^>]*>(.*?)</title>', body, re.I | re.S)
        title = re.sub(r'\s+', ' ', title_match.group(1)).strip()[:160] if title_match else ''
        cert_text = ' '.join(cert_hints.values())
        combined = raw_headers + '\n' + title + '\n' + cert_text + '\n' + body[:16384]
        apps = [name for name, pattern in _WEB_SIGNATURES if pattern.search(combined)]
        favicon = _favicon_probe(target, port, timeout, encrypted, hostname)
        if favicon and favicon['app'] and favicon['app'] not in apps:
            apps.append(favicon['app'])
        server = headers.get('server', '')
        product = server.split('/')[0].strip()[:80]
        version = server.split('/', 1)[1].split()[0][:40] if '/' in server else ''
        entry = {
            'port': port, 'protocol': 'tcp', 'status': 'open',
            'service': 'https' if encrypted else 'http',
            'product': product, 'version': version,
            'webApps': apps, 'title': title,
            'httpStatus': resp.status,
            'server': server,
            'poweredBy': headers.get('x-powered-by', ''),
        }
        if favicon:
            entry['faviconHash'] = favicon['mmh3']
            entry['faviconMd5'] = favicon['md5']
        if cert_hints:
            entry['tlsCert'] = cert_hints
        return entry
    except Exception:
        return None
    finally:
        conn.close()


def _banner_probe(target, port, timeout):
    active_probes = {
        6379: b'PING\r\n',
        6380: b'PING\r\n',
        11211: b'version\r\n',
        2181: b'ruok\n',
    }
    try:
        with socket.create_connection((target, port), timeout=max(0.5, min(float(timeout), 2.5))) as sock:
            sock.settimeout(max(0.5, min(float(timeout), 1.8)))
            try:
                raw = sock.recv(512)
            except OSError:
                raw = b''
            if not raw:
                probe = active_probes.get(port, b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n')
                try:
                    sock.sendall(probe)
                    raw = sock.recv(512)
                except OSError:
                    raw = b''
            text = raw.decode('utf-8', 'replace').strip()
            service = _PORT_DEFAULTS.get(port, 'unknown')
            product = ''
            for name, pattern in _BANNER_SIGNATURES:
                if pattern.search(text):
                    service = name
                    product = text.splitlines()[0][:100]
                    break
            return {
                'port': port, 'protocol': 'tcp', 'status': 'open',
                'service': service, 'product': product, 'version': '',
                'webApps': [], 'title': '',
                'banner': text[:200] if text else '',
            }
    except OSError:
        return None


def service_fingerprint(target, ports, timeout=1.5, hostname=None, scheme=None):
    """Deeply identify protocol, product/version, HTTP title, Favicon hash, TLS cert, and 115+ Web/middleware components."""
    def inspect_port(port):
        entry = None
        if port in _WEB_PORTS or scheme in ('http', 'https'):
            encrypted = scheme == 'https' if scheme else port in (443, 7443, 8443, 9443, 10443)
            entry = _http_probe(target, port, timeout, encrypted, hostname)
            if entry is None and not scheme and encrypted:
                entry = _http_probe(target, port, timeout, False, hostname)
        if entry is None:
            entry = _banner_probe(target, port, timeout)
        return entry

    services = []
    if ports:
        with ThreadPoolExecutor(max_workers=min(8, len(ports))) as pool:
            for item in pool.map(inspect_port, ports):
                if item:
                    services.append(item)
    services.sort(key=lambda item: item['port'])
    hosts = [{'ip': target, 'services': services}] if services else []
    apps_found = sorted({app for svc in services for app in svc.get('webApps', [])})
    return {
        'available': True,
        'status': 'completed' if services else 'partial',
        'profile': 'native-service-fingerprint',
        'target': target,
        **({'serverName': hostname} if hostname else {}),
        'hosts': hosts,
        'services': services,
        'webApps': apps_found,
        'signatureCount': len(_WEB_SIGNATURES),
        'faviconSignatureCount': len(_FAVICON_MMH3),
        'reason': (f'深度指纹识别完成 {len(services)}/{len(ports)} 个端口（内置 {len(_WEB_SIGNATURES)} 项组件与 {len(_FAVICON_MMH3)} 项 Favicon 特征）'
                   + (f'，识别组件：{"、".join(apps_found[:8])}' if apps_found else '') + '。'),
    }
