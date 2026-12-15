"""Classify from protocol identity, OS and service fingerprints, never port numbers."""
import json
import re


DEVICE_TYPES = {
    'printer': '打印机', 'router': '网关', 'switch': '交换机', 'webcam': '摄像头',
    'storage-misc': 'NAS', 'firewall': '防火墙', 'wap': '无线AP',
    'phone': '移动设备', 'voip phone': 'IP电话', 'media device': '媒体设备',
}
DEVICE_PATTERNS = (
    ('打印机', r'\b(?:laserjet|officejet|deskjet|jetdirect|xerox|epson)\b|brother\s+(?:mfc|hl|dcp)', '打印产品指纹'),
    ('NAS', r'\b(?:synology|diskstation|qnap|truenas|freenas)\b', '存储产品指纹'),
    ('摄像头', r'\b(?:hikvision|dahua|axis\s+(?:network|camera)|network[ -]camera|ip[ -]camera)\b', '摄像设备指纹'),
    ('交换机', r'\b(?:comware|procurve|switchos)\b|(?:cisco|aruba|hpe?|huawei|h3c)\b.{0,40}\bswitch\b', '交换设备指纹'),
    ('防火墙', r'\b(?:fortigate|pfsense|opnsense|pan-os|sophos\s+firewall)\b', '防火墙产品指纹'),
    ('网关', r'\b(?:routeros|openwrt|dd-wrt|internetgatewaydevice)\b', '网关产品指纹'),
    ('移动设备', r'\b(?:android|iphone|ipad)\b|\bapple ios\b', '移动系统声明'),
)
ROLE_PATTERNS = (
    ('MySQL 数据库', r'\b(?:mysql|mariadb)\b'), ('PostgreSQL 数据库', r'\bpostgres(?:ql)?\b'),
    ('MongoDB 数据库', r'\bmongodb\b'), ('Redis 数据库', r'\bredis\b'),
    ('SQL Server 数据库', r'\bmssql\b|microsoft sql server'), ('Oracle 数据库', r'\boracle[- ](?:tns|database|db)\b'),
    ('缓存服务', r'\bmemcached\b'), ('搜索服务', r'\b(?:elasticsearch|opensearch)\b'),
    ('容器管理', r'\b(?:docker|kubernetes|kubelet)\b'),
    ('打印服务', r'\b(?:cups|ipp|ipps|printer|jetdirect)\b|_(?:ipp|ipps|printer)\._tcp'),
    ('文件共享', r'\b(?:smb|microsoft-ds|netbios-ssn|samba|nfs|afp)\b|_smb\._tcp'),
    ('Web 服务', r'\bhttps?(?:-proxy)?\b|\b(?:nginx|apache|iis|uvicorn|tornado)\b|_http\._tcp'),
    ('SSH 管理', r'\b(?:ssh|openssh|dropbear)\b|_ssh\._tcp'),
    ('远程桌面', r'\b(?:rdp|ms-wbt-server)\b|microsoft terminal service'),
    ('DNS 服务', r'\b(?:domain|dnsmasq|bind)\b'),
)


def _unique(values):
    return list(dict.fromkeys(value for value in values if value))


def _remember(previous, item):
    # Repeated bare protocol results must not evict an earlier OS/model fingerprint.
    records, signatures = [], set()
    for record in reversed(list(previous) + [item]):
        if not record.get('attributes') and not record.get('services') and not record.get('names'):
            continue
        signature = json.dumps({key: value for key, value in record.items() if key != 'evidence'}, sort_keys=True)
        if signature in signatures:
            continue
        signatures.add(signature)
        records.append(record)
    def weight(record):
        return (8 if record.get('attributes') else 0) + max((
            (12 if service.get('deviceType') else 0) + (8 if service.get('osType') else 0)
            + (5 if service.get('product') else 0) + (4 if service.get('identity') or service.get('types') else 0)
            + (2 if service.get('service') else 0) for service in record.get('services', [])), default=0)
    selected = sorted(enumerate(records), key=lambda pair: (-weight(pair[1]), pair[0]))[:32]
    return [record for _, record in sorted(selected, key=lambda pair: -pair[0])]


def describe(asset, observation, evidence):
    previous = asset.get('identity', {})
    item = {'evidence': evidence, 'attributes': observation.get('identity', {}),
            'services': [service for service in observation.get('services', [])
                         if service.get('method') != 'table' and service.get('status', 'open') == 'open'],
            'names': _unique(asset.get('hostnames', []) + observation.get('names', [])
                             + [name for service in observation.get('services', []) for name in service.get('names', [])])}
    observations = _remember(previous.get('observations', []), item)
    services = [service for record in observations for service in record.get('services', [])
                if service.get('method') != 'table' and service.get('status', 'open') == 'open']
    attributes = [record['attributes'] for record in observations if record.get('attributes')]
    names = _unique([name for record in observations for name in record.get('names', [])]
                    + [attr.get('computerName', '') for attr in attributes])
    model = next((attr['printer-make-and-model'] for attr in reversed(attributes) if attr.get('printer-make-and-model')), '')
    products = _unique([' '.join(filter(None, [service.get('product'), service.get('version')])) for service in services if service.get('product')]
                       + [attr[key] for attr in attributes for key in ('server', 'poweredBy') if attr.get(key)]
                       + [service['identity']['server'] for service in services if service.get('identity', {}).get('server')])
    operating = _unique([service.get('osType', '') for service in services]
                        + [attr.get('os', '') for attr in attributes])
    signals, basis = {}, []
    def device(kind, reason, strength):
        if strength > signals.get(kind, (0, ''))[0]:
            signals[kind] = (strength, reason)
    for service in services:
        declared = DEVICE_TYPES.get(str(service.get('deviceType', '')).lower())
        if declared and service.get('method') == 'probed':
            device(declared, '服务指纹声明设备类型 ' + service['deviceType'], 100)
        # WSD Types and UPnP service types identify classes; names alone are weaker hints.
        metadata = service.get('identity', {})
        declared_types = ' '.join(service.get('types', []) + service.get('scopes', [])
                                  + [str(metadata.get(key, '')) for key in ('st', 'usn')]).lower()
        if re.search(r'(?:networkvideotransmitter|onvif.*(?:video|camera))', declared_types):
            device('摄像头', 'WS-Discovery 声明视频设备类型', 95)
        if re.search(r'(?:^|[:/])(?:printdevice|printer)(?:\b|:)', declared_types):
            device('打印机', '设备发现协议声明打印设备类型', 95)
        if 'internetgatewaydevice' in declared_types:
            device('网关', 'UPnP 声明 InternetGatewayDevice', 95)
        if 'mediarenderer' in declared_types or 'mediaserver' in declared_types:
            device('媒体设备', 'UPnP 声明媒体设备类型', 90)
    if model and not re.search(r'\b(?:cups|generic|virtual|pdf)\b', model, re.I):
        device('打印机', 'IPP 返回设备型号 ' + model[:160], 100)
    # Only actual product/server fields are used as product evidence. Arbitrary titles are not hardware proof.
    product_text = ' '.join(products).lower()
    for kind, pattern, reason in DEVICE_PATTERNS:
        if re.search(pattern, product_text):
            device(kind, reason, 80)
    # A specific management-page product declaration can supplement a missing Server header.
    for attr in attributes:
        title = str(attr.get('title', ''))
        if re.match(r'^(?:mikrotik\s+)?routeros\b|^openwrt\b', title, re.I):
            device('网关', '管理页面声明 ' + title[:100], 75)
        if re.match(r'^(?:synology\s+(?:diskstation|nas)|qnap\s+(?:nas|qts)|truenas)\b', title, re.I):
            device('NAS', '管理页面声明 ' + title[:100], 75)
    protocols = ' '.join(str(service.get('service', '')) for service in services).lower()
    discovery_names = ' '.join(name for service in services for name in service.get('names', [])).lower()
    role_text = product_text + ' ' + protocols + ' ' + discovery_names
    roles = [label for label, pattern in ROLE_PATTERNS if re.search(pattern, role_text)]
    # A full OS declaration outranks a service-role grouping, which says nothing about physical form.
    os_text = ' '.join(operating).lower()
    cpes = ' '.join(str(cpe) for service in services for cpe in service.get('cpe', [])).lower()
    system_text = os_text + ' ' + cpes
    families = [label for label, pattern in (
        ('Windows', r'\bwindows\b|:microsoft:windows'),
        ('macOS', r'\b(?:macos|mac os|os x)\b|:apple:mac_os'),
        ('Linux', r'\blinux\b|:linux:|:ubuntu:|:debian:')) if re.search(pattern, system_text)]
    os_conflict = len(families) > 1
    os_category, os_reason = '', ''
    if re.search(r'\b(?:android|ios|iphone|ipad)\b', system_text):
        device('移动设备', '服务返回移动操作系统声明', 90)
    elif re.search(r'windows[ _]server|windows_server', system_text):
        os_category, os_reason = 'Windows服务器', '系统声明包含 Windows Server'
    elif re.search(r'\bwindows\b|:microsoft:windows', system_text):
        os_category, os_reason = 'Windows主机', '服务返回 Windows 系统指纹'
    elif re.search(r'\b(?:macos|mac os|os x)\b|:apple:mac_os', system_text):
        os_category, os_reason = 'Mac主机', '服务返回 macOS 系统指纹'
    elif re.search(r'\blinux\b|:linux:|:ubuntu:|:debian:', system_text):
        os_category, os_reason = 'Linux主机', '服务返回 Linux 系统指纹'
    elif re.search(r'\bunix\b|\bfreebsd\b|\bopenbsd\b|\bnetbsd\b', system_text):
        os_category, os_reason = 'Unix主机', '服务返回 Unix/BSD 系统指纹'
    if not os_category and 'samba' not in product_text:
        if re.search(r'\bmicrosoft windows\b|\bmicrosoft (?:iis|httpapi)|for_windows', product_text):
            os_category, os_reason = 'Windows主机', '服务声明 Windows 产品'
    if not os_category and re.search(r'\b(?:ubuntu|debian|centos|red hat|fedora|alpine)\b', product_text):
        os_category, os_reason = 'Linux主机', '服务版本包含 Linux 发行版标识'
    if not os_category and any(re.search(r'^(?:desktop|destop|laptop|notebook|workstation)[-_]', name, re.I) for name in names):
        os_category, os_reason = 'Windows主机', '计算机名称符合 Windows 常用命名格式'
    conflict = False
    if signals:
        ordered = sorted(signals.items(), key=lambda pair: (-pair[1][0], pair[0]))
        strength = ordered[0][1][0]
        contenders = [kind for kind, value in ordered if value[0] == strength]
        conflict = len(contenders) > 1
        # A conflicting hardware assertion is kept visible, rather than settled by set iteration order.
        kind = contenders[0] if not conflict else '主机'
        category = kind if not conflict else os_category or '电脑主机'
        confidence = 'identified' if not conflict and strength >= 95 else 'inferred' if not conflict else 'unknown'
        basis = [value[1] for _, value in ordered[:3]]
    elif os_conflict:
        category, kind, confidence = '多系统服务主机', '主机', 'inferred'
        basis = ['服务响应包含不同系统声明：' + '、'.join(families)]
    elif os_category:
        category, kind, confidence = os_category, '服务器' if os_category == 'Windows服务器' else '主机', 'inferred'
        basis = [os_reason]
    else:
        category, kind, confidence = '电脑主机', '主机', 'unknown'
        role_groups = [('数据库服务', lambda value: '数据库' in value), ('容器服务', lambda value: value == '容器管理'),
                       ('缓存服务', lambda value: value == '缓存服务'), ('搜索服务', lambda value: value == '搜索服务'),
                       ('打印服务', lambda value: value == '打印服务'), ('文件共享主机', lambda value: value == '文件共享'),
                       ('Web服务', lambda value: value == 'Web 服务'), ('远程管理主机', lambda value: value in ('SSH 管理', '远程桌面')),
                       ('DNS服务', lambda value: value == 'DNS 服务')]
        for label, accepts in role_groups:
            matched = [role for role in roles if accepts(role)]
            if matched:
                category, confidence = label, 'inferred'
                basis = ['实际协议或产品指纹：' + '、'.join(matched)]
                break
    summary = ' · '.join(filter(None, [category, model or ' / '.join(products[:3]),
                                       ' / '.join(operating), '、'.join(roles)]))
    return {'type': kind, 'groupKey': category,
            'identity': {'deviceType': kind, 'category': category, 'model': model,
                         'os': ' / '.join(operating), 'products': products, 'roles': roles,
                         'basis': basis, 'confidence': confidence, 'summary': summary,
                         'conflict': conflict or os_conflict, 'observations': observations}}
