"""Validated observation contracts and deterministic analysis, independent of UI/HTTP."""
from datetime import datetime
from ipaddress import IPv4Address, IPv4Network
from typing import Literal
from uuid import UUID
import re
from pydantic import Field, StrictInt, model_validator
from .plan_models import Contract


def normalize_mac(value):
    if not re.fullmatch(r'(?:[0-9a-fA-F]{12}|(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4})', value):
        raise ValueError('MAC 地址格式无效')
    value = re.sub(r'[-:.]', '', value).lower()
    if value == '000000000000' or int(value[:2], 16) & 1:
        raise ValueError('需要有效的单播 MAC 地址')
    return value


def evidence_records(body):
    return [record for key in ('links', 'arp', 'fdb', 'routes') for record in body.get(key, [])]


class ObservedAsset(Contract):
    id: str = Field(min_length=1, max_length=100)
    ip: str
    name: str | None = Field(default=None, min_length=1, max_length=160)
    subnet: str | None = None
    type: Literal['probe', 'router', 'switch', 'pc', 'server', 'iot', 'honey'] | None = None
    ports: list[StrictInt] | None = Field(default=None, max_length=100)
    os: str | None = Field(default=None, max_length=160)
    mac: str | None = Field(default=None, max_length=32)

    @model_validator(mode='after')
    def valid(self):
        address = IPv4Address(self.ip)
        if self.mac is not None:
            self.mac = normalize_mac(self.mac)
        if self.subnet:
            network = IPv4Network(self.subnet, strict=False)
            if address not in network:
                raise ValueError('资产 IP 不属于所填子网')
            self.subnet = str(network)
        if self.ports and any(p < 1 or p > 65535 for p in self.ports):
            raise ValueError('端口须为 1–65535 的整数')
        return self


class ObservedLink(Contract):
    id: str = Field(min_length=1, max_length=100)
    source: str = Field(min_length=1, max_length=100)
    target: str = Field(min_length=1, max_length=100)
    kind: Literal['neighbor', 'flow']
    protocol: str = Field(min_length=1, max_length=30)
    localPort: str | None = Field(default=None, min_length=1, max_length=100)
    remotePort: str | None = Field(default=None, max_length=100)
    port: StrictInt | None = Field(default=None, ge=1, le=65535)

    @model_validator(mode='after')
    def valid(self):
        if self.source == self.target:
            raise ValueError('连接两端不能相同')
        if self.kind == 'neighbor' and (self.protocol not in ['LLDP', 'CDP'] or not self.localPort):
            raise ValueError('邻居连接需要 LLDP/CDP 和本地端口')
        return self


class AddressEvidence(Contract):
    id: str = Field(min_length=1, max_length=100)
    observer: str = Field(min_length=1, max_length=100)
    ip: str
    mac: str = Field(max_length=32)
    vlan: StrictInt | None = Field(default=None, ge=1, le=4094)
    interface: str | None = Field(default=None, min_length=1, max_length=100)
    state: Literal['Reachable', 'Stale', 'Delay', 'Probe', 'Permanent'] | None = None

    @model_validator(mode='after')
    def valid(self):
        IPv4Address(self.ip)
        self.mac = normalize_mac(self.mac)
        return self


class ForwardingEvidence(Contract):
    id: str = Field(min_length=1, max_length=100)
    switch: str = Field(min_length=1, max_length=100)
    port: str = Field(min_length=1, max_length=100)
    mac: str = Field(max_length=32)
    vlan: StrictInt | None = Field(default=None, ge=1, le=4094)

    @model_validator(mode='after')
    def valid(self):
        self.mac = normalize_mac(self.mac)
        return self


class RouteEvidence(Contract):
    id: str = Field(min_length=1, max_length=100)
    observer: str = Field(min_length=1, max_length=100)
    destination: str
    nextHop: str
    interface: str = Field(min_length=1, max_length=100)
    metric: StrictInt = Field(ge=0, le=2**32-1)

    @model_validator(mode='after')
    def valid(self):
        self.destination = str(IPv4Network(self.destination, strict=False))
        self.nextHop = str(IPv4Address(self.nextHop))
        return self


class ObservationInput(Contract):
    batchId: UUID
    source: str = Field(min_length=1, max_length=200)
    observedAt: datetime
    assets: list[ObservedAsset] = Field(default_factory=list, max_length=300)
    links: list[ObservedLink] = Field(default_factory=list, max_length=500)
    arp: list[AddressEvidence] = Field(default_factory=list, max_length=500)
    fdb: list[ForwardingEvidence] = Field(default_factory=list, max_length=500)
    routes: list[RouteEvidence] = Field(default_factory=list, max_length=500)

    @model_validator(mode='after')
    def valid(self):
        records = [*self.links, *self.arp, *self.fdb, *self.routes]
        if not self.source.strip() or '请填写' in self.source or not (self.assets or records):
            raise ValueError('需要来源和至少一条观测')
        if self.observedAt.tzinfo is None:
            raise ValueError('观测时间必须包含时区')
        if len(records) > 500:
            raise ValueError('每批连接证据合计最多 500 条')
        if len({a.id for a in self.assets}) != len(self.assets) or len({e.id for e in records}) != len(records):
            raise ValueError('同一批次的资产和证据 ID 必须唯一')
        return self


class AnalysisRetry(Contract):
    requestId: UUID
    expectedVersion: int = Field(ge=1)


class BatchView(Contract):
    id: UUID
    source: str
    observedAt: datetime
    assetCount: int
    linkCount: int
    status: Literal['pending', 'running', 'completed', 'failed']
    attempts: int
    summary: str
    error: str
    mode: Literal['rules', 'siliconflow'] = 'rules'


class TopologyView(Contract):
    raw: dict
    batches: list[BatchView]


class ObservationPreview(Contract):
    revision: int
    duplicate: bool
    raw: dict


def materialize(rows):
    """Newer observations update only supplied fields; late batches cannot regress assets."""
    assets, neighbors, flows, arp, fdb, routes = {}, [], [], [], [], []
    for row in sorted(rows, key=lambda r: (r.payload['observedAt'], r.id)):
        body = row.payload
        for item in body['assets']:
            assets[item['id']] = {**assets.get(item['id'], {}), **item}
            if 'mac' in item:
                assets[item['id']]['macEvidence'] = {'evidenceId': row.id + '/asset/' + item['id'],
                    'collector': body['source'], 'observedAt': body['observedAt']}
        for link in body['links']:
            evidence = {'observedAt': body['observedAt'], 'evidenceId': row.id + '/' + link['id'], 'collector': body['source']}
            if link['kind'] == 'neighbor':
                neighbors.append({**evidence, 'local': link['source'], 'remote': link['target'],
                                  'protocol': link['protocol'], 'localPort': link['localPort'], 'remotePort': link.get('remotePort', '')})
            else:
                flows.append({**evidence, 'source': link['source'], 'target': link['target'],
                              'protocol': link['protocol'], **({'port': link['port']} if 'port' in link else {})})
        for key, output in [('arp', arp), ('fdb', fdb), ('routes', routes)]:
            for record in body.get(key, []):
                output.append({**record, 'observedAt': body['observedAt'],
                               'evidenceId': row.id + '/' + record['id'], 'collector': body['source']})
    latest = max((r.payload['observedAt'] for r in rows), default='')
    return {'version': 1, 'demo': False, 'label': '服务端分批观测', 'collectedAt': latest,
            'assets': list(assets.values()), 'neighbors': neighbors, 'flows': flows, 'arp': arp, 'fdb': fdb, 'routes': routes}


def analyze_batch(body):
    # Pure baseline analysis. This adapter makes no model/network calls.
    assets, links = body['assets'], body['links']
    neighbors = sum(e['kind'] == 'neighbor' for e in links)
    arp, fdb, routes = len(body.get('arp', [])), len(body.get('fdb', [])), len(body.get('routes', []))
    missing_ports = sum('ports' not in a for a in assets)
    services = sum(len(set(a.get('ports', []))) for a in assets)
    return (f"本批保存 {len(assets)} 条资产观测、{len(links) + arp + fdb + routes} 条网络证据。"
            f'包含 {neighbors} 条邻居证据、{len(links) - neighbors} 条通信证据；'
            f'{arp} 条 ARP、{fdb} 条 FDB、{routes} 条路由。路由仅为本机转发配置，ARP 仅记录地址映射，FDB 仅支持推测可达；'
            f'资产记录包含 {services} 个端口条目，{missing_ports} 条记录未提供端口信息。'
            '缺少端点的证据等待后续批次补齐；同网段不自动补线。'
            '本分析依据所给观测，来源需结合采集记录核对；开放端口不等于漏洞或攻击。')
