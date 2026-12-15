"""Passive subdomain evidence from 22 intelligence sources (14 public + 8 optional API-key sources).

These sources return historical/public DNS and certificate data. Results remain
candidate evidence until a separately authorized active check receives a reply.
"""
import base64
import concurrent.futures
import csv
import io
import json
import os
import re
import socket
import urllib.parse
import urllib.request


_USER_AGENT = 'TraceGrid passive asset discovery/1.0'
_HOST_PATTERN = re.compile(r'(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')
_BODY_LIMIT = 2_000_000


def _get(url, timeout, headers=None):
    merged = {'User-Agent': _USER_AGENT, 'Accept': 'application/json,text/plain,text/html,*/*'}
    if headers:
        merged.update(headers)
    request = urllib.request.Request(url, headers=merged)
    with urllib.request.urlopen(request, timeout=max(3, min(float(timeout), 20))) as response:
        return response.read(_BODY_LIMIT + 1)[:_BODY_LIMIT].decode('utf-8', 'replace')


def _in_domain(value, domain):
    name = value.strip().lower().rstrip('.').lstrip('*.')
    try:
        name = name.encode('idna').decode('ascii')
    except UnicodeError:
        return None
    return name if name == domain or name.endswith('.' + domain) else None


def _crtsh(domain, timeout):
    query = urllib.parse.urlencode({'q': '%.' + domain, 'output': 'json'})
    rows = json.loads(_get('https://crt.sh/?' + query, timeout))
    return [line for row in rows if isinstance(row, dict)
            for line in str(row.get('name_value', '')).splitlines()]


def _alienvault(domain, timeout):
    body = _get('https://otx.alienvault.com/api/v1/indicators/domain/' +
                urllib.parse.quote(domain, safe='') + '/passive_dns', timeout)
    response = json.loads(body)
    return [item.get('hostname', '') for item in response.get('passive_dns', [])
            if isinstance(item, dict)]


def _hackertarget(domain, timeout):
    url = 'https://api.hackertarget.com/hostsearch/?' + urllib.parse.urlencode({'q': domain})
    body = _get(url, timeout)
    if body.lower().startswith(('error', 'api count')):
        raise ValueError(body[:160])
    return [row[0] for row in csv.reader(io.StringIO(body)) if row]


def _rapiddns(domain, timeout):
    body = _get('https://rapiddns.io/subdomain/' + urllib.parse.quote(domain, safe='') + '?full=1', timeout)
    return _HOST_PATTERN.findall(body)


def _anubis(domain, timeout):
    body = _get('https://jonlu.ca/anubis/subdomains/' + urllib.parse.quote(domain, safe=''), timeout)
    values = json.loads(body)
    if not isinstance(values, list):
        raise ValueError('invalid source response')
    return [value for value in values if isinstance(value, str)]


def _threatminer(domain, timeout):
    query = urllib.parse.urlencode({'q': domain, 'rt': '5'})
    body = _get('https://api.threatminer.org/v2/domain.php?' + query, timeout)
    values = json.loads(body).get('results', [])
    if not isinstance(values, list):
        raise ValueError('invalid source response')
    return [value for value in values if isinstance(value, str)]


def _wayback(domain, timeout):
    query = urllib.parse.urlencode({'url': '*.' + domain + '/*', 'output': 'txt',
                                   'fl': 'original', 'collapse': 'urlkey', 'filter': 'statuscode:200',
                                   'limit': '10000'})
    body = _get('https://web.archive.org/cdx/search/cdx?' + query, timeout)
    return _HOST_PATTERN.findall(body)


def _sublist3r(domain, timeout):
    url = 'https://api.sublist3r.com/search.php?' + urllib.parse.urlencode({'domain': domain})
    values = json.loads(_get(url, timeout))
    if not isinstance(values, list):
        raise ValueError('invalid source response')
    return [value for value in values if isinstance(value, str)]


def _threatcrowd(domain, timeout):
    url = 'https://ci-www.threatcrowd.org/searchApi/v2/domain/report/?' + urllib.parse.urlencode({'domain': domain})
    values = json.loads(_get(url, timeout)).get('subdomains', [])
    if not isinstance(values, list):
        raise ValueError('invalid source response')
    return [value for value in values if isinstance(value, str)]


def _sitedossier(domain, timeout):
    body = _get('http://www.sitedossier.com/parentdomain/' + urllib.parse.quote(domain, safe=''), timeout)
    return _HOST_PATTERN.findall(body)


def _sonarsearch(domain, timeout):
    body = _get('https://sonar.omnisint.io/subdomains/' + urllib.parse.quote(domain, safe=''), timeout)
    values = json.loads(body)
    if not isinstance(values, list):
        raise ValueError('invalid source response')
    return [value for value in values if isinstance(value, str)]


def _commoncrawl(domain, timeout):
    query = urllib.parse.urlencode({'url': '*.' + domain, 'output': 'json', 'limit': '200'})
    body = _get('https://index.commoncrawl.org/CC-MAIN-2024-51-index?' + query, timeout)
    return _HOST_PATTERN.findall(body)


def _archiveis(domain, timeout):
    body = _get('https://archive.is/timemap/*.' + urllib.parse.quote(domain, safe=''), timeout)
    return _HOST_PATTERN.findall(body)


def _riddler(domain, timeout):
    url = 'https://riddler.io/search/exportcsv?' + urllib.parse.urlencode({'q': 'pld:' + domain})
    return _HOST_PATTERN.findall(_get(url, timeout))


# Optional API-key intelligence sources (auto-enabled when corresponding env var is set)
def _fofa(domain, timeout, key):
    email, _, api_key = key.partition(':')
    qbase64 = base64.b64encode(f'domain="{domain}"'.encode()).decode()
    query = urllib.parse.urlencode({'email': email, 'key': api_key or key, 'qbase64': qbase64, 'fields': 'host', 'size': '500'})
    rows = json.loads(_get('https://fofa.info/api/v1/search/all?' + query, timeout)).get('results', [])
    return _HOST_PATTERN.findall(json.dumps(rows))


def _hunter(domain, timeout, key):
    qbase64 = base64.urlsafe_b64encode(f'domain.suffix="{domain}"'.encode()).decode()
    query = urllib.parse.urlencode({'api-key': key, 'search': qbase64, 'page': '1', 'page_size': '100'})
    data = json.loads(_get('https://hunter.qianxin.com/openApi/search?' + query, timeout)).get('data', {})
    return [item.get('domain', '') for item in (data.get('arr') or []) if isinstance(item, dict)]


def _shodan(domain, timeout, key):
    url = f'https://api.shodan.io/dns/domain/{urllib.parse.quote(domain, safe="")}?' + urllib.parse.urlencode({'key': key})
    subs = json.loads(_get(url, timeout)).get('subdomains', [])
    return [f'{sub}.{domain}' for sub in subs if isinstance(sub, str) and sub]


def _zoomeye(domain, timeout, key):
    url = 'https://api.zoomeye.org/domain/search?' + urllib.parse.urlencode({'q': domain, 'type': '1', 'page': '1'})
    rows = json.loads(_get(url, timeout, headers={'API-KEY': key})).get('list', [])
    return [item.get('name', '') for item in rows if isinstance(item, dict)]


def _virustotal(domain, timeout, key):
    url = f'https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(domain, safe="")}/subdomains?limit=100'
    rows = json.loads(_get(url, timeout, headers={'x-apikey': key})).get('data', [])
    return [item.get('id', '') for item in rows if isinstance(item, dict)]


def _threatbook(domain, timeout, key):
    query = urllib.parse.urlencode({'apikey': key, 'resource': domain})
    data = json.loads(_get('https://api.threatbook.cn/v3/domain/sub_domains?' + query, timeout)).get('data', {})
    return data.get('sub_domains', {}).get('data', []) if isinstance(data, dict) else []


def _fullhunt(domain, timeout, key):
    url = f'https://fullhunt.io/api/v1/domain/{urllib.parse.quote(domain, safe="")}/subdomains'
    return json.loads(_get(url, timeout, headers={'X-API-KEY': key})).get('hosts', [])


def _passivetotal(domain, timeout, key):
    token = base64.b64encode(key.encode()).decode()
    url = 'https://api.passivetotal.org/v2/enrichment/subdomains?' + urllib.parse.urlencode({'query': domain})
    subs = json.loads(_get(url, timeout, headers={'Authorization': 'Basic ' + token})).get('subdomains', [])
    return [f'{sub}.{domain}' for sub in subs if isinstance(sub, str) and sub]


_SOURCES = {
    'crt.sh': _crtsh,
    'AlienVault OTX': _alienvault,
    'HackerTarget': _hackertarget,
    'RapidDNS': _rapiddns,
    'Anubis': _anubis,
    'ThreatMiner': _threatminer,
    'Wayback Machine': _wayback,
    'Sublist3r': _sublist3r,
    'ThreatCrowd': _threatcrowd,
    'SiteDossier': _sitedossier,
    'SonarSearch': _sonarsearch,
    'CommonCrawl': _commoncrawl,
    'Archive.is': _archiveis,
    'Riddler': _riddler,
}

_API_SOURCES = {
    'FOFA': ('TRACEGRID_FOFA_KEY', _fofa),
    'Hunter': ('TRACEGRID_HUNTER_KEY', _hunter),
    'Shodan': ('TRACEGRID_SHODAN_KEY', _shodan),
    'ZoomEye': ('TRACEGRID_ZOOMEYE_KEY', _zoomeye),
    'VirusTotal': ('TRACEGRID_VT_KEY', _virustotal),
    'ThreatBook': ('TRACEGRID_THREATBOOK_KEY', _threatbook),
    'FullHunt': ('TRACEGRID_FULLHUNT_KEY', _fullhunt),
    'PassiveTotal': ('TRACEGRID_PASSIVETOTAL_KEY', _passivetotal),
}


def discover(domain, timeout=8, limit=500):
    domain = (domain or '').strip().lower().rstrip('.')
    try:
        domain = domain.encode('idna').decode('ascii')
    except UnicodeError:
        domain = ''
    if (not domain or len(domain) > 253 or '/' in domain or ':' in domain
            or not _HOST_PATTERN.fullmatch(domain)):
        return {'available': False, 'status': 'skipped', 'reason': '需要一个明确的域名', 'hosts': []}

    active_sources = dict(_SOURCES)
    source_status = {}
    for name, (env_var, handler) in _API_SOURCES.items():
        key = os.environ.get(env_var, '').strip()
        if key:
            active_sources[name] = lambda d, t, fn=handler, k=key: fn(d, t, k)
        else:
            source_status[name] = {'status': 'unconfigured', 'reason': f'未配置环境变量 {env_var}，已跳过'}

    names_by_source = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(active_sources))) as pool:
        futures = {pool.submit(source, domain, timeout): name for name, source in active_sources.items()}
        for future, source in ((future, futures[future]) for future in futures):
            try:
                names = sorted({clean for value in future.result(timeout=max(3, min(timeout, 20)))
                                if (clean := _in_domain(str(value), domain))})
                names_by_source[source] = names
                source_status[source] = {'status': 'completed', 'namesFound': len(names)}
            except Exception as error:
                source_status[source] = {'status': 'unknown',
                                         'reason': type(error).__name__}

    provenance = {}
    for source, names in names_by_source.items():
        for name in names:
            provenance.setdefault(name, []).append(source)

    observations = []
    for name in sorted(provenance)[:max(1, min(int(limit), 2000))]:
        try:
            addresses = sorted({item[4][0] for item in socket.getaddrinfo(
                name, None, socket.AF_INET, socket.SOCK_STREAM)})
        except OSError:
            addresses = []
        for address in addresses:
            observations.append({'ip': address, 'names': [name], 'services': [],
                                'sources': sorted(provenance[name]),
                                'observation': '公开情报源记录并解析到此地址；尚未探测目标是否响应',
                                'candidate': True})

    queried = len(active_sources)
    successes = sum(item['status'] == 'completed' for item in source_status.values())
    count = len(provenance)
    return {'available': successes > 0, 'status': 'completed' if successes == queried else 'partial' if successes else 'unknown',
            'profile': 'passive-subdomain-discovery', 'domain': domain,
            'sources': source_status, 'sourcesSucceeded': successes, 'sourcesQueried': queried,
            'namesFound': count, 'resolvedNames': len({item['names'][0] for item in observations}),
            'hosts': observations[:max(1, min(int(limit), 2000)) * 4],
            'reason': f'查询 {successes}/{queried} 个已启用情报源（共支持 {len(_SOURCES) + len(_API_SOURCES)} 源），整理出 {count} 个域名，其中 {len({item["names"][0] for item in observations})} 个解析到 IPv4；仅为候选线索，未探测在线状态。'}
