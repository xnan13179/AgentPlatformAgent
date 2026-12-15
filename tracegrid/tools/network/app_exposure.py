"""Native declarative read-only application & management-console exposure verification engine.

Performs strictly non-destructive HTTP GET/HEAD response signature matching with Soft-404
suppression across 34+ built-in enterprise rules, optional custom JSON rules placed in
config/rules/, and YAML plugin packs placed in config/plugins/. Supports both
fingerprint-guided selection and explicit AI-selected rule IDs via templateIds.
"""
import hashlib
import http.client
import json
from pathlib import Path
import re
import time
from .services import http_connection
from ...domain import plugins as plugin_packs

MAX_RULES_PER_CALL = 16
MAX_BODY = 32768
_CUSTOM_RULES_DIR = Path(__file__).resolve().parents[3] / 'config' / 'rules'

RULES = (
    {
        'id': 'swagger-ui-exposed',
        'app': 'Swagger UI',
        'title': 'Swagger / OpenAPI / Knife4j 接口文档公开暴露',
        'severity': 'medium',
        'category': 'API 文档暴露',
        'paths': ('/swagger-ui.html', '/swagger-ui/index.html', '/doc.html', '/v2/api-docs', '/v3/api-docs', '/openapi.json'),
        'bodyPatterns': (r'swagger-ui|swagger ui|knife4j|openapi["\']?\s*:\s*["\']3\.|swagger["\']?\s*:\s*["\']2\.',),
        'impact': '未认证访问者可直接读取后端 API 路径、参数结构和调试入口，增大接口越权与信息泄露风险。',
        'recommendation': '在生产环境关闭公开 Swagger/OpenAPI/Knife4j 文档，或将其限制在受信内网与身份认证之后。',
    },
    {
        'id': 'druid-monitor-exposed',
        'app': 'Alibaba Druid',
        'title': 'Alibaba Druid 监控控制台未授权暴露',
        'severity': 'high',
        'category': '管理控制台暴露',
        'paths': ('/druid/index.html', '/druid/basic.json', '/druid/websession.html'),
        'bodyPatterns': (r'Druid Stat Index|druid\.index|"ResultCode"\s*:\s*1',),
        'impact': '公开的 Druid 监控页面可能暴露 SQL 统计、会话信息、数据源配置与运行状态。',
        'recommendation': '为 Druid 监控页配置强认证与 IP 白名单，或在生产环境关闭 StatViewServlet 外部暴露。',
    },
    {
        'id': 'spring-actuator-exposed',
        'app': 'Spring Boot',
        'title': 'Spring Boot Actuator 监控端点公开可访问',
        'severity': 'high',
        'category': '应用诊断暴露',
        'paths': ('/actuator', '/actuator/env', '/actuator/mappings', '/actuator/beans', '/actuator/health'),
        'bodyPatterns': (r'"_links"\s*:|"propertySources"\s*:|"contexts"\s*:|"status"\s*:\s*"UP"',),
        'impact': '未受保护的 Actuator 端点可能暴露应用路由、Bean 结构、运行配置与内部服务信息。',
        'recommendation': '仅暴露必要的 /actuator/health 并限制 management.endpoints.web.exposure.include，将管理端口隔离至内网。',
    },
    {
        'id': 'grafana-public-settings',
        'app': 'Grafana',
        'title': 'Grafana 登录或公开接口版本暴露',
        'severity': 'low',
        'category': '运维面板暴露',
        'paths': ('/api/health', '/login'),
        'bodyPatterns': (r'"database"\s*:\s*"ok"|"commit"\s*:|grafanaBootData',),
        'impact': 'Grafana 运维监控面板暴露在可访问网络中，可获取版本信息并需重点核对匿名访问与补丁级别。',
        'recommendation': '限制 Grafana 访问来源至内网运维网段，禁用匿名访问并及时更新至官方维护版本。',
    },
    {
        'id': 'jenkins-unauth-info',
        'app': 'Jenkins',
        'title': 'Jenkins 管理界面或 API 未认证可访问',
        'severity': 'high',
        'category': 'CI/CD 暴露',
        'paths': ('/api/json', '/login'),
        'bodyPatterns': (r'"mode"\s*:\s*"NORMAL"|"jobs"\s*:\s*\[|X-Jenkins',),
        'impact': '未认证访问 Jenkins API 或控制台可能暴露构建项目信息、节点配置及潜在未授权操作风险。',
        'recommendation': '启用 Jenkins 安全矩阵授权，禁止匿名只读访问并限制管理面来源 IP。',
    },
    {
        'id': 'jira-user-info-leak',
        'app': 'Atlassian Jira',
        'title': 'Atlassian Jira 公开元数据接口暴露',
        'severity': 'medium',
        'category': '应用信息暴露',
        'paths': ('/rest/api/2/serverInfo', '/secure/ViewUserHover.jspa'),
        'bodyPatterns': (r'"baseUrl"\s*:|"versionNumbers"\s*:|atlassian-jira',),
        'impact': '公开元数据接口可暴露 Jira 精确版本与部署信息，需核对匿名枚举配置与补丁级别。',
        'recommendation': '升级 Jira 至最新维护版本，按官方加固指南收紧匿名访问权限。',
    },
    {
        'id': 'confluence-public-info',
        'app': 'Atlassian Confluence',
        'title': 'Atlassian Confluence 公开入口或版本信息暴露',
        'severity': 'medium',
        'category': '应用信息暴露',
        'paths': ('/login.action', '/rest/api/space'),
        'bodyPatterns': (r'Atlassian Confluence|ajs-version-number|x-confluence-request-time',),
        'impact': 'Confluence 知识库对外暴露版本及空间信息，需重点核对匿名空间权限与历史补丁状态。',
        'recommendation': '关闭非必要匿名空间访问，升级至最新 LTS 版本并限制外部直连。',
    },
    {
        'id': 'gitlab-public-explore',
        'app': 'GitLab',
        'title': 'GitLab 公开项目或注册入口暴露',
        'severity': 'medium',
        'category': 'CI/CD 暴露',
        'paths': ('/explore/projects', '/api/v4/projects', '/users/sign_in'),
        'bodyPatterns': (r'GitLab|"path_with_namespace"|_gitlab_session',),
        'impact': 'GitLab 对外暴露时需重点核对公开仓库、公开注册与 API 匿名可见范围，防止源码外泄。',
        'recommendation': '关闭 GitLab 公开自助注册，核查公开项目可见性并限制仅内网或 VPN 访问。',
    },
    {
        'id': 'nacos-console-exposed',
        'app': 'Nacos',
        'title': 'Nacos 配置中心控制台公开暴露',
        'severity': 'high',
        'category': '配置中心暴露',
        'paths': ('/nacos/', '/nacos/v1/console/server/state'),
        'bodyPatterns': (r'Nacos|"standalone_mode"|"version"\s*:',),
        'impact': 'Nacos 控制台若未开启鉴权或暴露公网，可能导致微服务配置与注册信息泄露。',
        'recommendation': '开启 Nacos 鉴权（nacos.core.auth.enabled=true），修改默认密钥并限制仅内网访问。',
    },
    {
        'id': 'kibana-exposed',
        'app': 'Kibana',
        'title': 'Kibana 数据分析面板公开可访问',
        'severity': 'medium',
        'category': '运维面板暴露',
        'paths': ('/api/status', '/app/kibana'),
        'bodyPatterns': (r'"kibana"|"overall"\s*:\s*\{"state"|kbn-injected-metadata',),
        'impact': '公开的 Kibana 状态或入口页面可能暴露日志分析集群版本与访问入口。',
        'recommendation': '为 Kibana 强制启用身份认证与反向代理访问控制，避免直接暴露到非受信网段。',
    },
    {
        'id': 'elasticsearch-unauth-api',
        'app': 'Elasticsearch',
        'title': 'Elasticsearch HTTP 集群接口未认证响应',
        'severity': 'high',
        'category': '数据存储暴露',
        'paths': ('/', '/_cat/indices?v'),
        'bodyPatterns': (r'"cluster_name"\s*:|"tagline"\s*:\s*"You Know, for Search"|health\s+status\s+index',),
        'impact': '未启认证的 Elasticsearch HTTP 端口可能暴露集群状态、索引清单及业务日志数据。',
        'recommendation': '启用 Elasticsearch 安全认证（xpack.security.enabled=true）并将 9200 端口限制为仅内网访问。',
    },
    {
        'id': 'graphql-introspection',
        'app': 'GraphQL',
        'title': 'GraphQL 调试入口或文档界面暴露',
        'severity': 'medium',
        'category': 'API 调试暴露',
        'paths': ('/graphql', '/graphiql', '/playground'),
        'bodyPatterns': (r'GraphiQL|GraphQL Playground|"errors"\s*:\s*\[\{"message"',),
        'impact': '公开的 GraphQL 调试页面或未限制的 Introspection 可能暴露完整数据模型。',
        'recommendation': '在生产环境关闭 GraphiQL/Playground 及 Introspection，并对查询实施深度与权限控制。',
    },
    {
        'id': 'tomcat-default-pages',
        'app': 'Apache Tomcat',
        'title': 'Apache Tomcat 默认管理或示例页面可访问',
        'severity': 'medium',
        'category': '中间件默认配置',
        'paths': ('/manager/html', '/docs/', '/examples/'),
        'bodyPatterns': (r'Apache Tomcat|Tomcat Web Application Manager|Servlet Examples',),
        'impact': '保留默认文档、示例或对外暴露 Manager 入口会增大中间件攻击面。',
        'recommendation': '生产环境删除 docs/examples 默认应用，并将 manager 控制台限制为本地或受信管理网段。',
    },
    {
        'id': 'weblogic-console-exposed',
        'app': 'WebLogic',
        'title': 'Oracle WebLogic 管理控制台入口暴露',
        'severity': 'high',
        'category': '中间件默认配置',
        'paths': ('/console/login/LoginForm.jsp', '/console/'),
        'bodyPatterns': (r'WebLogic Server Administration Console|Oracle WebLogic Server',),
        'impact': 'WebLogic 管理控制台对外暴露会显著增加管理面口令攻击与历史组件漏洞暴露面。',
        'recommendation': '将 WebLogic /console 限制在独立运维管理网段，及时应用官方季度补丁 (CPU)。',
    },
    {
        'id': 'backup-config-exposed',
        'app': 'Web',
        'title': 'Web 常见配置文件或源码元数据公开暴露',
        'severity': 'high',
        'category': '敏感文件暴露',
        'paths': ('/.git/config', '/.svn/entries', '/.env', '/web.config', '/config.json', '/application.yml'),
        'bodyPatterns': (r'\[core\]|repositoryformatversion|<configuration>|"database"|spring:\s*\n|^[A-Z0-9_]{3,}=.{2,}',),
        'impact': '公开可读取的配置或版本控制元数据可能泄露架构、内部地址或凭据配置线索。',
        'recommendation': '禁止 Web 服务器对外提供隐藏目录、版本控制目录和配置文件，核查部署打包流程。',
    },
    {
        'id': 'apache-status-info',
        'app': 'Apache HTTP',
        'title': 'Apache server-status 或 server-info 状态页公开暴露',
        'severity': 'medium',
        'category': '应用诊断暴露',
        'paths': ('/server-status', '/server-info'),
        'bodyPatterns': (r'Apache Server Status for|Apache Server Information|Total accesses:',),
        'impact': '公开的 Apache 状态页会持续暴露实时请求 URL、客户端 IP、模块配置与进程信息。',
        'recommendation': '在 Apache 配置中限制 /server-status 与 /server-info 仅允许 127.0.0.1 访问或直接禁用。',
    },
    {
        'id': 'xxljob-admin-exposed',
        'app': 'XXL-JOB',
        'title': 'XXL-JOB 调度中心控制台公开暴露',
        'severity': 'medium',
        'category': '任务调度暴露',
        'paths': ('/xxl-job-admin/toLogin', '/toLogin'),
        'bodyPatterns': (r'XXL-JOB|分布式任务调度平台',),
        'impact': '任务调度中心暴露在非受信网络时，若存在默认口令或弱口令将带来高危远程任务执行风险。',
        'recommendation': '限制 XXL-JOB 调度中心仅允许内网访问，修改默认管理员密码并配置 accessToken。',
    },
    {
        'id': 'prometheus-metrics-exposed',
        'app': 'Prometheus',
        'title': 'Prometheus 监控指标或管理接口公开暴露',
        'severity': 'medium',
        'category': '运维面板暴露',
        'paths': ('/metrics', '/api/v1/status/buildinfo'),
        'bodyPatterns': (r'# HELP |prometheus_build_info|"version"\s*:',),
        'impact': '公开的 Prometheus 指标与构建信息可能暴露内部主机名、服务拓扑与运行时指标。',
        'recommendation': '将 Prometheus 端口与 /metrics 接口限制在内部监控网络并配置反向代理鉴权。',
    },
    {
        'id': 'consul-api-exposed',
        'app': 'Consul',
        'title': 'Consul 服务注册与配置接口公开暴露',
        'severity': 'high',
        'category': '配置中心暴露',
        'paths': ('/v1/agent/self', '/ui/'),
        'bodyPatterns': (r'"Config"\s*:\s*\{|"Datacenter"|Consul by HashiCorp',),
        'impact': '未启 ACL 的 Consul HTTP API 可能暴露集群节点、服务注册表及内部配置信息。',
        'recommendation': '启用 Consul ACL 权限控制，关闭未授权 HTTP API 暴露并限制仅受信内网访问。',
    },
    {
        'id': 'etcd-api-exposed',
        'app': 'Etcd',
        'title': 'Etcd 集群版本或键值接口公开暴露',
        'severity': 'high',
        'category': '配置中心暴露',
        'paths': ('/version', '/v2/keys/'),
        'bodyPatterns': (r'"etcdserver"\s*:|"etcdcluster"\s*:|"action"\s*:\s*"get"',),
        'impact': '未启双向 TLS 与鉴权的 Etcd 接口可能暴露集群配置、Kubernetes 元数据与密钥信息。',
        'recommendation': '为 Etcd 强制启用客户端证书双向认证 (mTLS) 与 RBAC，并仅监听内网管理地址。',
    },
    {
        'id': 'harbor-registry-exposed',
        'app': 'Harbor',
        'title': 'Harbor 镜像仓库系统信息公开暴露',
        'severity': 'low',
        'category': '容器平台暴露',
        'paths': ('/api/v2.0/systeminfo', '/api/systeminfo'),
        'bodyPatterns': (r'"harbor_version"|"auth_mode"',),
        'impact': '镜像仓库公开接口暴露版本及认证模式，需核对公开项目权限与镜像拉取控制。',
        'recommendation': '限制 Harbor 管理访问来源，核查公开项目与匿名拉取策略并保持版本更新。',
    },
    {
        'id': 'docker-registry-unauth',
        'app': 'Docker Registry',
        'title': 'Docker Registry 镜像目录 API 未认证可访问',
        'severity': 'high',
        'category': '容器平台暴露',
        'paths': ('/v2/_catalog', '/v2/'),
        'bodyPatterns': (r'"repositories"\s*:\s*\[|Docker-Distribution-Api-Version',),
        'impact': '未认证的 Docker Registry 可能允许枚举并拉取私有业务镜像，存在源码和配置泄露风险。',
        'recommendation': '为 Docker Registry 启用 Token/Basic + TLS 认证，并限制来源网段。',
    },
    {
        'id': 'k8s-api-kubelet-exposed',
        'app': 'Kubernetes API',
        'title': 'Kubernetes API 或 Kubelet 只读接口暴露',
        'severity': 'high',
        'category': '容器平台暴露',
        'paths': ('/version', '/pods', '/api/v1'),
        'bodyPatterns': (r'"gitVersion"\s*:\s*"v\d|"kind"\s*:\s*"PodList"|"kind"\s*:\s*"APIResourceList"',),
        'impact': 'Kubernetes 控制面或 Kubelet 只读端口暴露可能泄露集群版本、Pod 清单与工作负载信息。',
        'recommendation': '禁用 Kubelet 10255 只读端口与匿名认证，限制 6443/10250 仅受信管理网段访问。',
    },
    {
        'id': 'portainer-exposed',
        'app': 'Portainer',
        'title': 'Portainer 容器管理面板入口暴露',
        'severity': 'medium',
        'category': '容器平台暴露',
        'paths': ('/api/status', '/'),
        'bodyPatterns': (r'"Version"\s*:.*Portainer|portainer\.io|"InstanceID"',),
        'impact': '容器编排面板对外暴露可能增加管理面风险，需确认初始化状态与访问隔离。',
        'recommendation': '将 Portainer 限制在受信内网管理面，启用 MFA 并及时更新版本。',
    },
    {
        'id': 'minio-console-exposed',
        'app': 'MinIO',
        'title': 'MinIO 对象存储控制台或健康接口暴露',
        'severity': 'low',
        'category': '数据存储暴露',
        'paths': ('/minio/health/live', '/login'),
        'bodyPatterns': (r'MinIO Console|x-amz-request-id|Server:\s*MinIO',),
        'impact': '对象存储管理面板暴露时需核对存储桶公开策略与管理员凭据强度。',
        'recommendation': '隔离 MinIO 控制台端口至内网，核查匿名公开 Bucket 策略并启用强密钥管理。',
    },
    {
        'id': 'rabbitmq-management-exposed',
        'app': 'RabbitMQ Management',
        'title': 'RabbitMQ 管理控制台公开暴露',
        'severity': 'medium',
        'category': '消息队列暴露',
        'paths': ('/', '/api/whoami'),
        'bodyPatterns': (r'RabbitMQ Management|"rabbitmq_version"',),
        'impact': '消息队列管理面板暴露在非受信网络中，需核对默认账号与访问控制策略。',
        'recommendation': '禁止 RabbitMQ 管理口对外网开放，禁用默认 guest 远程访问并启用强认证与 TLS。',
    },
    {
        'id': 'activemq-console-exposed',
        'app': 'Apache ActiveMQ',
        'title': 'Apache ActiveMQ 管理控制台公开暴露',
        'severity': 'high',
        'category': '消息队列暴露',
        'paths': ('/admin/', '/'),
        'bodyPatterns': (r'Apache ActiveMQ|ActiveMQ Web Console',),
        'impact': 'ActiveMQ 控制台暴露在非受信网络时需核对默认口令、认证保护及补丁状态。',
        'recommendation': '修改 ActiveMQ 默认管理口令，限制 8161/61616 仅内网访问并升级至官方最新维护版本。',
    },
    {
        'id': 'rocketmq-console-exposed',
        'app': 'Apache RocketMQ',
        'title': 'Apache RocketMQ 运维控制台公开暴露',
        'severity': 'high',
        'category': '消息队列暴露',
        'paths': ('/cluster/list.query', '/'),
        'bodyPatterns': (r'rocketmq-console|rocketmq dashboard|"brokerAddrTable"',),
        'impact': '未启认证的 RocketMQ 控制台可直接查看集群 Broker 拓扑与主题队列配置。',
        'recommendation': '为 RocketMQ Dashboard 启用登录鉴权，并限制仅运维内网可访问。',
    },
    {
        'id': 'zabbix-frontend-exposed',
        'app': 'Zabbix',
        'title': 'Zabbix 监控系统 Web 入口暴露',
        'severity': 'medium',
        'category': '运维面板暴露',
        'paths': ('/zabbix/', '/index.php'),
        'bodyPatterns': (r'Zabbix SIA|zbx_session|zabbix_url',),
        'impact': 'Zabbix 监控平台对外暴露时需重点核对 guest 匿名登录状态、前端版本与访问来源。',
        'recommendation': '禁用 Zabbix Guest 匿名账户，及时应用安全更新并将监控前端隔离在内网。',
    },
    {
        'id': 'sonarqube-unauth-projects',
        'app': 'SonarQube',
        'title': 'SonarQube 代码审计平台公开接口暴露',
        'severity': 'high',
        'category': 'CI/CD 暴露',
        'paths': ('/api/projects/search', '/api/system/status'),
        'bodyPatterns': (r'"components"\s*:\s*\[|"status"\s*:\s*"UP".*"version"',),
        'impact': '未开启强制认证的 SonarQube 可能向匿名访客暴露内部研发项目名称、缺陷详情与源码片段。',
        'recommendation': '在 SonarQube 中开启 Force user authentication，并限制仅研发内网访问。',
    },
    {
        'id': 'nexus-repository-exposed',
        'app': 'Nexus Repository',
        'title': 'Nexus 制品仓库公开信息暴露',
        'severity': 'low',
        'category': 'CI/CD 暴露',
        'paths': ('/service/rest/v1/status', '/'),
        'bodyPatterns': (r'Nexus Repository Manager|Server:\s*Nexus',),
        'impact': '制品仓库对外暴露需核对匿名读取私有组件与版本补丁情况。',
        'recommendation': '关闭非必要的匿名仓库读取权限，及时更新 Nexus 版本并配置访问控制。',
    },
    {
        'id': 'phpmyadmin-adminer-exposed',
        'app': 'phpMyAdmin',
        'title': 'phpMyAdmin / Adminer 数据库 Web 管理端暴露',
        'severity': 'high',
        'category': '管理控制台暴露',
        'paths': ('/phpmyadmin/', '/pma/', '/adminer.php'),
        'bodyPatterns': (r'phpMyAdmin|pma_username|Login - Adminer',),
        'impact': '数据库 Web 管理工具直接暴露在非受信网络中，大幅增大数据库未授权与弱口令风险。',
        'recommendation': '生产环境移除或严格通过 VPN/跳板机与 IP 白名单限制数据库 Web 管理入口。',
    },
    {
        'id': 'jupyter-notebook-exposed',
        'app': 'Jupyter Notebook',
        'title': 'Jupyter Notebook / JupyterLab 交互界面公开暴露',
        'severity': 'high',
        'category': '开发诊断暴露',
        'paths': ('/tree', '/lab', '/api/status'),
        'bodyPatterns': (r'Jupyter Notebook|JupyterLab|"connections"\s*:\s*\d',),
        'impact': '对外暴露的 Jupyter 服务若认证配置不当，可能导致工作区数据泄露或高危风险。',
        'recommendation': '禁止 Jupyter 监听公网，强制启用强 Token/密码与反向代理身份认证。',
    },
    {
        'id': 'enterprise-oa-portal-exposed',
        'app': 'FineReport',
        'title': '企业报表/OA 管理门户特征暴露（FineReport / RuoYi）',
        'severity': 'low',
        'category': '企业应用暴露',
        'paths': ('/webroot/decision/login', '/captchaImage', '/login'),
        'bodyPatterns': (r'FineReport|帆软报表|若依管理系统|"captchaEnabled"',),
        'impact': '企业报表或管理门户对外可见，需持续核对版本补丁、强认证与弱口令策略。',
        'recommendation': '将企业内部报表与后台门户收敛至内网或零信任网关，及时应用官方安全补丁。',
    },
)

_ALLOWED_SEVERITIES = {'low', 'medium', 'high', 'critical'}


def _load_custom_rules():
    """Load optional read-only rules from config/rules/*.json and config/plugins.

    JSON is the legacy single-file format; YAML plugin packs are the supported
    extension point. Both are validated defensively and only GET/HEAD rules are
    accepted. A broken plugin is skipped by the loader and never partially used.
    """
    loaded = []
    if _CUSTOM_RULES_DIR.is_dir():
        for path in sorted(_CUSTOM_RULES_DIR.glob('*.json')):
            try:
                raw = json.loads(path.read_text(encoding='utf-8'))
            except (OSError, ValueError):
                continue
            items = raw if isinstance(raw, list) else [raw]
            for item in items:
                if not isinstance(item, dict):
                    continue
                method = str(item.get('method', 'GET')).upper()
                if method not in ('GET', 'HEAD'):
                    continue
                rid = str(item.get('id', '')).strip()
                paths = [p for p in item.get('paths', []) if isinstance(p, str) and p.startswith('/')]
                patterns = [p for p in item.get('bodyPatterns', []) if isinstance(p, str) and p]
                if not rid or not paths or not patterns:
                    continue
                sev = str(item.get('severity', 'medium')).lower()
                loaded.append({
                    'id': rid[:80],
                    'app': str(item.get('app', 'Custom'))[:60],
                    'title': str(item.get('title', rid))[:140],
                    'severity': sev if sev in _ALLOWED_SEVERITIES else 'medium',
                    'category': str(item.get('category', '自定义只读规则'))[:60],
                    'method': method,
                    'paths': tuple(paths[:8]),
                    'bodyPatterns': tuple(patterns[:6]),
                    'impact': str(item.get('impact', '命中自定义只读暴露特征，需结合资产用途复核。'))[:300],
                    'recommendation': str(item.get('recommendation', '限制目标路径的访问来源并核查配置。'))[:300],
                    'custom': True,
                })
    # YAML plugin packs are already validated and normalised by the domain loader.
    loaded.extend(plugin_packs.load_plugins()['rules'])
    return tuple(loaded)


def all_rules():
    merged = {r['id']: r for r in RULES}
    for custom in _load_custom_rules():
        merged[custom['id']] = custom
    return tuple(merged.values())


RULES_BY_ID = {rule['id']: rule for rule in RULES}


def catalog():
    return [{'id': r['id'], 'app': r['app'], 'title': r['title'], 'severity': r['severity'],
             'category': r['category'], **({'custom': True} if r.get('custom') else {}),
             **({'plugin': r['pluginId']} if r.get('pluginId') else {})}
            for r in all_rules()]


def _request(target, port, path, timeout, encrypted, hostname, method='GET'):
    conn = http_connection(target, port, max(1.0, min(float(timeout), 3.0)), encrypted, hostname, verify=False)
    try:
        conn.request(method, path, headers={'User-Agent': 'TraceGrid-ExposureAudit/2', 'Connection': 'close', 'Accept-Encoding': 'identity'})
        resp = conn.getresponse()
        body = b'' if method == 'HEAD' else resp.read(MAX_BODY + 1)[:MAX_BODY]
        headers_text = '\n'.join(f'{k}: {v}' for k, v in resp.getheaders())
        return resp.status, headers_text, body
    except (OSError, ValueError, http.client.HTTPException, TimeoutError):
        return None, '', b''
    finally:
        conn.close()


def app_exposure_audit(target, port, timeout=2.0, encrypted=False, hostname=None, template_ids=None, service_hint=''):
    """Run selected or fingerprint-matched read-only application/console exposure checks."""
    rules_now = all_rules()
    by_id = {r['id']: r for r in rules_now}
    if template_ids:
        selected = [by_id[rid] for rid in template_ids if rid in by_id][:MAX_RULES_PER_CALL]
    else:
        lower = (service_hint or '').lower()
        universal = {'swagger-ui-exposed', 'spring-actuator-exposed', 'druid-monitor-exposed',
                     'backup-config-exposed', 'graphql-introspection', 'apache-status-info',
                     'phpmyadmin-adminer-exposed', 'prometheus-metrics-exposed'}
        selected = [r for r in rules_now if r['id'] in universal or (r['app'].lower() in lower and lower) or r.get('custom')]
        if len(selected) < 10:
            for r in rules_now:
                if r not in selected:
                    selected.append(r)
                if len(selected) >= 10:
                    break
        selected = selected[:MAX_RULES_PER_CALL]

    deadline = time.monotonic() + 24
    base_status, _, base_body = _request(target, port, '/.tracegrid-404-baseline-9c31', timeout, encrypted, hostname)
    base_hash = hashlib.sha256(base_body).hexdigest() if base_status is not None else ''

    matches = []
    checks = []
    tested = 0
    for rule in selected:
        if time.monotonic() >= deadline:
            break
        hit_path = None
        hit_status = None
        method = rule.get('method', 'GET')
        for path in rule['paths']:
            if time.monotonic() >= deadline:
                break
            status, headers_text, body = _request(target, port, path, timeout, encrypted, hostname, method=method)
            tested += 1
            if status is None or not (200 <= status < 300 or status == 401 and rule['id'] in ('tomcat-default-pages', 'activemq-console-exposed')):
                continue
            body_hash = hashlib.sha256(body).hexdigest()
            if method == 'GET' and base_status == status and body_hash == base_hash and len(body) > 0:
                continue
            combined = headers_text + '\n' + body.decode('utf-8', 'replace')
            if any(re.search(pat, combined, re.I | re.M) for pat in rule['bodyPatterns']):
                hit_path = path
                hit_status = status
                break
        if hit_path:
            matches.append({
                'templateId': rule['id'], 'app': rule['app'], 'title': rule['title'],
                'severity': rule['severity'], 'category': rule['category'],
                'matchedAt': hit_path, 'httpStatus': hit_status,
                'impact': rule['impact'], 'recommendation': rule['recommendation'],
            })
            checks.append({
                'id': rule['id'], 'title': rule['title'], 'status': 'review',
                'detail': f'只读请求 {method} {hit_path} 返回 HTTP {hit_status} 并命中 {rule["app"]} 暴露特征；未保存敏感正文。',
                'recommendation': rule['recommendation'],
            })
        else:
            checks.append({
                'id': rule['id'], 'title': rule['title'], 'status': 'unknown',
                'detail': f'未在预设路径命中 {rule["app"]} 暴露规则；未命中不代表资产完全安全。',
                'recommendation': '结合真实部署路径与访问控制配置持续复核。',
            })

    return {
        'available': True,
        'status': 'completed',
        'profile': 'native-app-exposure-audit',
        'target': target,
        'port': port,
        'encrypted': encrypted,
        **({'serverName': hostname} if hostname else {}),
        'selectedTemplates': [r['id'] for r in selected],
        'totalRuleLibrary': len(rules_now),
        'requestsSent': tested,
        'matches': matches,
        'checks': checks,
        'reason': f'应用暴露与配置核查执行 {len(selected)} 条只读规则（规则库共 {len(rules_now)} 条，{tested} 次请求），命中 {len(matches)} 项暴露线索。',
    }
