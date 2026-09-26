"""Read-only Windows inventory adapter and pure normalization, independent of UI/store."""
import json
import os
import platform
import subprocess
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid5
from pydantic import Field
from .plan_models import Contract
from .collection import allowed_networks, expand_targets, new_plan
from .observations import normalize_mac, ObservationInput

STAGES = [('discovery', '网卡与 IPv4'), ('services', '路由与网关'), ('connections', '邻居地址映射')]
LIMIT = 500
# No user text is interpolated into these fixed, read-only scripts.
QUERIES = {
    'discovery': """$adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
@(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Select-Object -First 501 | ForEach-Object {
 $ip = $_; $adapter = $adapters | Where-Object { $_.ifIndex -eq $ip.InterfaceIndex } | Select-Object -First 1
 [pscustomobject]@{ ip=$ip.IPAddress; prefix=[int]$ip.PrefixLength; interface=[int]$ip.InterfaceIndex; name=([string]$ip.InterfaceAlias).Substring(0,[Math]::Min(80,([string]$ip.InterfaceAlias).Length)); mac=[string]$adapter.MacAddress; state=[string]$ip.AddressState }
})""",
    'services': """@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop | Select-Object -First 501 | ForEach-Object {
 [pscustomobject]@{ interface=[int]$_.InterfaceIndex; destination=[string]$_.DestinationPrefix; nextHop=[string]$_.NextHop; metric=[int]$_.RouteMetric }
})""",
    'connections': """@(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop | Select-Object -First 501 | ForEach-Object {
 [pscustomobject]@{ interface=[int]$_.InterfaceIndex; ip=[string]$_.IPAddress; mac=[string]$_.LinkLayerAddress; state=[string]$_.State }
})""",
}


class InventoryInput(Contract):
    requestId: UUID
    conversationId: UUID
    title: str = Field(min_length=1, max_length=100)
    targets: list[str] = Field(min_length=1, max_length=64)


class InventoryStepView(Contract):
    id: str
    title: str
    status: Literal['pending', 'running', 'completed', 'failed']
    attempts: int = Field(ge=0, le=3)
    observedAt: str | None
    records: list[dict] = Field(max_length=500)
    omitted: int = Field(ge=0)
    notes: list[str]
    error: str


class InventoryView(Contract):
    agentId: UUID | None = None
    status: Literal['running', 'paused', 'completed', 'partial', 'cancelled']
    targets: list[str]
    executionPoint: str
    steps: list[InventoryStepView] = Field(min_length=3, max_length=3)
    processed: int = Field(ge=0, le=3)
    total: Literal[3]
    activeStep: str | None


def preview_inventory(body, networks=None):
    if platform.system() != 'Windows':
        raise ValueError('本机采集需要 API 与 Worker 同机运行在 Windows；其他机器请选择独立 Agent 采集入口')
    targets = expand_targets(body.targets)
    networks = allowed_networks() if networks is None else networks
    if not networks or any(not any(IPv4Address(ip) in n for n in networks) for ip in targets):
        raise ValueError('保存范围不在服务端 HONEYAGENT_ALLOWED_CIDRS 白名单内')
    return {'targets': targets, 'host': platform.node(), 'executionPoint': 'Windows Worker 本机 · ' + platform.node(),
            'capabilities': [title for _, title in STAGES],
            'gaps': ['只读取本机已有表项，不探测目标主机、不保证邻居在线',
                     '仅保存范围内资产；路由和 ARP 不证明物理直连',
                     '不采集 LLDP/FDB、不检测漏洞、不部署蜜点；本次使用本地规则分析']}


def inventory_plan(identifier, targets, at):
    plan = new_plan(identifier, targets, at)
    plan.update(executor='windows-local', events=[])
    for index, (_, title) in enumerate(STAGES):
        plan['steps'][index].update(title=title, status='pending', choice='agent', reason='')
    return plan


class InventoryReadError(ValueError):
    """Only fixed, safe messages from our built-in process adapter."""


def read_windows_stage(stage, runner=subprocess.run):
    if platform.system() != 'Windows' or stage not in QUERIES:
        raise InventoryReadError('当前执行节点不支持该 Windows 采集步骤')
    executable = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    script = "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false); $rows=@(& {" + QUERIES[stage] + "}); ConvertTo-Json -InputObject @($rows) -Depth 4 -Compress"
    env = {k: v for k, v in os.environ.items() if k not in {'SILICONFLOW_API_KEY', 'HONEYAGENT_DEV_TOKEN', 'DATABASE_URL'}}
    try:
        result = runner([str(executable), '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script],
                        capture_output=True, timeout=12, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0), env=env)
    except subprocess.TimeoutExpired:
        raise InventoryReadError('Windows 读取超过 12 秒；可单独重试本步骤') from None
    except OSError:
        raise InventoryReadError('无法启动 Windows PowerShell 采集器') from None
    if result.returncode:
        raise InventoryReadError('Windows 表项读取失败，请检查 NetTCPIP 模块及本机读取权限')
    if len(result.stdout) > 256 * 1024:
        raise InventoryReadError('Windows 表项超过大小上限，本步骤未保存')
    try:
        rows = json.loads(result.stdout.decode('utf-8-sig'))
        if not isinstance(rows, list) or len(rows) > LIMIT or any(not isinstance(r, dict) for r in rows):
            raise InventoryReadError()
    except (ValueError, UnicodeError):
        raise InventoryReadError('Windows 表项格式无效或超过 500 条上限，本步骤未保存') from None
    return rows


def normalize_stage(stage, rows, targets, interfaces, run_id, attempt, observed_at):
    """Filter before persistence. Routes/cache are evidence, never physical edges."""
    if stage not in QUERIES or not isinstance(rows, list) or len(rows) > LIMIT:
        raise ValueError('采集结果格式或数量无效')
    scope = set(targets)
    assets, arp, routes, accepted, omitted = {}, [], [], [], 0
    batch_id = str(uuid5(UUID(run_id), stage + ':' + str(attempt)))
    def observer(interface):
        candidates = [r for r in interfaces if r['interface'] == interface and r['ip'] in scope]
        # Multiple local addresses need operator review; do not guess an observer.
        return candidates[0] if len(candidates) == 1 else None
    def ip(value):
        address = IPv4Address(value)
        if address.is_multicast or address.is_unspecified or address.is_loopback or str(address) == '255.255.255.255':
            raise ValueError()
        return str(address)
    for index, row in enumerate(rows):
        try:
            interface = row['interface']
            if type(interface) is not int or interface <= 0 or interface > 2**31-1:
                raise ValueError()
            record_id = stage + '-' + str(attempt) + '-' + str(index)
            if stage == 'discovery':
                address = ip(row['ip'])
                if address not in scope or row['state'] != 'Preferred' or type(row['prefix']) is not int:
                    raise ValueError()
                subnet = str(IPv4Network(f"{address}/{row['prefix']}", strict=False))
                mac = normalize_mac(row['mac'])
                name = str(row['name'])[:80]
                assets['ip-' + address] = {'id': 'ip-' + address, 'ip': address, 'name': name + ' · ' + address,
                                           'mac': mac, 'subnet': subnet, 'os': 'Windows', 'type': 'pc'}
                accepted.append({'interface': interface, 'ip': address, 'mac': mac, 'subnet': subnet, 'name': name})
            else:
                local = observer(interface)
                if not local:
                    raise ValueError()
                if stage == 'services':
                    destination = str(IPv4Network(row['destination'], strict=False))
                    next_hop = str(IPv4Address(row['nextHop']))
                    if next_hop != '0.0.0.0' and next_hop not in scope:
                        raise ValueError()
                    if type(row['metric']) is not int or not 0 <= row['metric'] <= 2**32-1:
                        raise ValueError()
                    routes.append({'id': record_id, 'observer': 'ip-' + local['ip'], 'destination': destination,
                                   'nextHop': next_hop, 'interface': str(interface), 'metric': row['metric']})
                    accepted.append(routes[-1])
                else:
                    address, mac = ip(row['ip']), normalize_mac(row['mac'])
                    if address not in scope or address in {r['ip'] for r in interfaces} or row['state'] not in ['Reachable', 'Stale', 'Delay', 'Probe', 'Permanent']:
                        raise ValueError()
                    arp.append({'id': record_id, 'observer': 'ip-' + local['ip'], 'ip': address, 'mac': mac,
                                'interface': str(interface), 'state': row['state']})
                    # Preserve conflicting mappings as evidence without selecting a MAC.
                    assets['ip-' + address] = {'id': 'ip-' + address, 'ip': address, 'name': address}
                    accepted.append(arp[-1])
        except (ValueError, TypeError, KeyError):
            omitted += 1
    if stage == 'discovery':
        conflicts = {r['ip'] for r in accepted if sum(v['ip'] == r['ip'] for v in accepted) > 1}
        omitted += sum(r['ip'] in conflicts for r in accepted)
        accepted = [r for r in accepted if r['ip'] not in conflicts]
        assets = {key: value for key, value in assets.items() if value['ip'] not in conflicts}
    body = {'batchId': batch_id, 'source': 'Windows 本机表项 / ' + dict(STAGES)[stage], 'observedAt': observed_at,
            'assets': list(assets.values()), 'links': [], 'arp': arp, 'routes': routes}
    payload = ObservationInput(**body).model_dump(mode='json', exclude_none=True) if assets or arp or routes else None
    notes = []
    if omitted:
        notes.append(f'{omitted} 条范围外、无效或无法唯一关联的记录未入图；未主动探测。')
    if not accepted:
        notes.append('未获得符合范围的记录；空结果不代表网络中没有设备。')
    if stage == 'connections':
        notes.append('邻居缓存可能过期；记录状态不代表持续在线，ARP 不证明物理直连。')
    if stage == 'services':
        notes.append('路由是本机转发配置，不表示下一跳已响应或链路已验证。')
    return {'payload': payload, 'records': accepted, 'omitted': omitted, 'notes': notes}
