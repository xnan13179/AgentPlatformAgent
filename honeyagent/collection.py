"""Bounded TCP collection contracts and adapter. No credentials, payloads or shell."""
import errno
import os
import socket
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address, IPv4Network
from typing import Literal
from uuid import UUID
from pydantic import Field, StrictInt, model_validator
from .plan_models import Contract


class CollectionInput(Contract):
    requestId: UUID
    conversationId: UUID
    title: str = Field(min_length=1, max_length=100)
    targets: list[str] = Field(min_length=1, max_length=64)
    ports: list[StrictInt] = Field(min_length=1, max_length=8)
    timeout: float = Field(default=1, ge=0.2, le=2, allow_inf_nan=False)
    analysis: Literal['rules', 'siliconflow'] = 'rules'
    allowExternalAnalysis: bool = False

    @model_validator(mode='after')
    def valid(self):
        if any(not 1 <= p <= 65535 for p in self.ports) or len(set(self.ports)) != len(self.ports):
            raise ValueError('需要 1–8 个不重复的有效端口')
        if self.analysis == 'siliconflow' and not self.allowExternalAnalysis:
            raise ValueError('启用模型分析须明确允许发送本次观测')
        return self


class CollectionView(Contract):
    status: Literal['running', 'paused', 'completed', 'partial', 'cancelled']
    targets: list[str]
    ports: list[int]
    processed: int
    results: list[dict]
    activeTarget: str | None
    analysis: Literal['rules', 'siliconflow']
    executionPoint: str = '服务端 Worker 所在主机'


def allowed_networks():
    value = os.environ.get('HONEYAGENT_ALLOWED_CIDRS', '')
    return [IPv4Network(part.strip(), strict=False) for part in value.split(',') if part.strip()]


def expand_targets(entries):
    addresses = []
    for value in entries:
        if len(value) > 32:
            raise ValueError('仅支持 IPv4 地址或 CIDR')
        if '/' in value:
            network = IPv4Network(value, strict=False)
            if network.num_addresses > 64:
                raise ValueError('每次采集最多 64 个目标，请缩小网段')
            candidates = list(network.hosts())
        else:
            candidates = [IPv4Address(value)]
        for address in candidates:
            if address.is_multicast or address.is_unspecified or str(address) == '255.255.255.255':
                raise ValueError('不支持组播、未指定地址或广播地址')
            if str(address) not in addresses:
                addresses.append(str(address))
        if len(addresses) > 64:
            raise ValueError('每次采集最多 64 个目标')
    return addresses


def preview(body, networks=None):
    networks = allowed_networks() if networks is None else networks
    targets = expand_targets(body.targets)
    if not networks or any(not any(IPv4Address(ip) in net for net in networks) for ip in targets):
        raise ValueError('目标不在服务端 HONEYAGENT_ALLOWED_CIDRS 白名单内')
    if body.analysis == 'siliconflow' and not (os.environ.get('SILICONFLOW_API_KEY') and os.environ.get('SILICONFLOW_MODEL')):
        raise ValueError('服务端未配置硅基流动 API Key 和模型')
    return {'targets': targets, 'ports': body.ports, 'timeout': body.timeout,
            'analysis': body.analysis, 'executionPoint': '服务端 Worker 所在主机',
            'capabilities': ['TCP 连接探测', '逐台资产观测', '端口状态'],
            'gaps': ['不采集 LLDP/FDB，不生成物理连线', '不识别漏洞或攻击者', '超时不代表主机不存在']}


def tcp_port(ip, port, timeout):
    # Numeric IPv4 only: no DNS resolution, application request, auth or banner reads.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((str(IPv4Address(ip)), port))
        status = 'open'
    except (socket.timeout, TimeoutError):
        status = 'timeout'
    except OSError as exc:
        status = 'closed' if exc.errno in {errno.ECONNREFUSED, 10061} or getattr(exc, 'winerror', None) == 10061 else 'error'
    return {'port': port, 'status': status}


def probe_host(ip, ports, timeout):
    with ThreadPoolExecutor(max_workers=min(4, len(ports))) as pool:
        return list(pool.map(lambda port: tcp_port(ip, port, timeout), ports))


def new_plan(identifier, targets, at):
    from .engine import iso, record
    definitions = [('discovery', '资产发现', []), ('services', 'TCP 端口观测', ['discovery']),
                   ('connections', '连接证据', ['discovery']), ('risks', '漏洞检测', ['services']),
                   ('placement', '部署建议', ['connections', 'risks']), ('report', '采集报告', ['placement'])]
    plan = {'schemaVersion': 1, 'id': identifier, 'version': 1, 'mode': 'automatic', 'status': 'running',
            'scope': targets, 'duration': 90, 'elapsed': 0, 'startedAt': iso(at), 'executor': 'tcp-connect',
            'evidence': [], 'events': [], 'steps': [
                {'id': key, 'title': title, 'dependsOn': deps, 'choice': 'agent', 'status': 'pending', 'elapsed': 0, 'reason': ''}
                for key, title, deps in definitions]}
    for step in plan['steps'][:2]:
        step['status'] = 'running'
    for step in plan['steps'][2:5]:
        step.update(choice='skip', status='skipped', reason='本采集器不具备此能力，未执行，不代表检查通过。')
    record(plan, 'collection.preflight', f'范围与能力预检通过：{len(targets)} 个目标，TCP 连接采集；不执行漏洞利用或登录。', at)
    record(plan, 'collection.started', '采集已排队，等待 Worker 逐台处理。资产和端口观测同步进行，连接/漏洞/部署步骤明确跳过。', at)
    return plan
