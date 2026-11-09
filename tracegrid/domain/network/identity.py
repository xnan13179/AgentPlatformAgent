"""Evidence-based device classification; service roles are separate from hardware identity."""
import json
import re


def describe(asset, observation, evidence):
    previous = asset.get('identity', {})
    observations = list(previous.get('observations', []))
    item = {'evidence': evidence, 'attributes': observation.get('identity', {}),
            'services': [s for s in observation.get('services', []) if s.get('method') != 'table'],
            'names': list(dict.fromkeys(asset.get('hostnames', []) + observation.get('names', []) + [name for service in observation.get('services', []) for name in service.get('names', [])]))}
    if item['attributes'] or item['services'] or item['names']:
        observations.append(item)
    observations = observations[-16:]
    text = json.dumps([{k: v for k, v in o.items() if k != 'evidence'} for o in observations], ensure_ascii=False).lower()
    attrs = [o['attributes'] for o in observations if o.get('attributes')]
    model = next((a['printer-make-and-model'] for a in reversed(attrs) if a.get('printer-make-and-model')), '')
    types = set()
    patterns = {'打印机': r'laserjet|officejet|deskjet|xerox|brother|epson|jetdirect',
                'NAS': r'synology|diskstation|qnap|truenas',
                '摄像头': r'hikvision|dahua|network.camera|ip.camera',
                '交换机': r'cisco.*switch|aruba.*switch|procurve|switchos',
                '网关': r'routeros|openwrt|pfsense|fortigate|internetgatewaydevice',
                '主机': r'windows 10|windows 11|mac os x|macos',
                '服务器': r'windows server'}
    for kind, pattern in patterns.items():
        if re.search(pattern, text): types.add(kind)
    # IPP may identify a print server; a model matching hardware is stronger evidence.
    if model and not re.search(r'cups|generic|virtual|pdf', model, re.I): types.add('打印机')
    declared = {s.get('deviceType') for o in observations for s in o.get('services', []) if s.get('method') == 'probed'}
    for value, kind in [('printer','打印机'),('router','网关'),('switch','交换机'),('webcam','摄像头'),('storage-misc','NAS')]:
        if value in declared: types.add(kind)
    computer_name = any(re.search(r'(?:^|[._-])(?:desktop|destop|laptop|notebook|workstation)[-_]', name, re.I) for item in observations for name in item.get('names', []))
    if computer_name and not types:
        types.add('主机')
    kind = next(iter(types)) if len(types) == 1 else '主机'
    roles = []
    for token, label in [('http','Web 服务'),('ssh','SSH 管理'),('smb','文件共享'),('mysql','MySQL 数据库'),('redis','Redis 数据库'),('postgres','PostgreSQL 数据库'),('_ipp','打印服务'),('printer','打印服务')]:
        if token in text: roles.append(label)
    products = list(dict.fromkeys(' '.join(filter(None, [s.get('product'), s.get('version')])) for o in observations for s in o.get('services', []) if s.get('product')))
    operating = list(dict.fromkeys(s.get('osType', '') for o in observations for s in o.get('services', []) if s.get('osType')))
    operating = list(dict.fromkeys(operating + [a['os'] for a in attrs if a.get('os')]))
    products = list(dict.fromkeys(products + [a[key] for a in attrs for key in ('server', 'poweredBy') if a.get(key)]))
    confidence = 'identified' if model and kind == '打印机' else 'inferred' if types and len(types) == 1 else 'unknown'
    summary = ' · '.join(filter(None, [kind, model or ' / '.join(products[:3]), ' / '.join(operating), '、'.join(dict.fromkeys(roles))]))
    return {'type': kind, 'identity': {'deviceType': kind, 'model': model, 'os': ' / '.join(operating),
        'products': products, 'roles': list(dict.fromkeys(roles)), 'confidence': confidence,
        'summary': summary, 'conflict': len(types) > 1, 'observations': observations}}
