# 内网资源发现、服务体检与自建 Agent 编排

客户端把用户需求、采集 Agent 和默认 IP/网段选项传给控制中心，中心解析各点范围并填充端口/协议默认策略。模型提交结构化计划，确定性校验器检查原子操作清单、依赖和边界；中心在每项工具操作后依据真实证据选择下一项，再由采集端执行。不依赖特定 Agent 框架。

状态接口返回 `network.interfaces`：从 Agent 本机操作系统读取网卡 IP、前缀、实际 CIDR 和默认路由，Linux 使用 `ip -j`，Windows 使用 `Get-NetIPAddress` / `Get-NetRoute`。这是只读清单，不触发扫描。新任务页展示默认 IP 和默认网段；大网段保留真实掩码，默认选择完整 CIDR；其他明确 IP 可通过对话指定。

每次新建或恢复网络任务，工具注册器重新读取网卡与 DNS，避免 Agent 长时间运行、切换 Wi-Fi/手机热点后仍沿用旧来源 IP 和解析器。此刷新不修改用户已确认的任务 CIDR；旧校园网任务不会因切换热点而自动改为扫描热点，须按新的实际范围创建任务。

```text
用户需求 → 中心规划与计划校验 → 根据证据选择下一项 → 采集端 SDK/协议工具
                                   ↑                       ↓
客户端 2D/3D、日志、体检、对话 ← 操作投影 ← 保存证据与游标 → 回传中心
```

| 模块 | 原子操作 | 实现与覆盖 |
| --- | --- | --- |
| 资源发现 | neighbor_inventory / neighbor_refresh | 探测前后读取真实 ARP/邻居缓存；不据缓存判定当前在线 |
| 资源发现 | dns_cache / dns_ptr | 系统缓存与配置解析器的反向名称查询，最多 32 查询/秒；仅为名称候选，不代表在线 |
| 资源发现 | local_discovery | 绑定网卡的 TTL=1 WS-Discovery/mDNS/SSDP 多播及 NBNS 广播；仅完整授权直连链路 |
| 资源发现 | arp_probe | Windows SendARP 无驱动地址解析；Linux packet socket 接收匹配回复；只限直连网段 |
| 资源发现 | nmap_host_probes | 原始 SYN/ACK、ICMP 和 UDP 多报文；权限/驱动不足明确跳过 |
| 资源发现 | naabu_discovery | 项目 Go SDK / 可选 CLI，限速 TCP Connect |
| 资源发现 | nmap_discovery | `-sT -Pn` 对全范围多端口扫描，不以 ICMP 过滤；只登记有真实 TCP 响应的地址 |
| 资源发现 | udp_discovery | 单播 NBNS、mDNS、SSDP、WS-Discovery 设备查询，实际协议回复、名称与服务线索 |
| 资源发现 | zmap_discovery | Linux 固定允许范围，每端口限速 SYN；与其他发现方式择用 |
| 资源发现 | icmp_echo / tcp_connect | 自有 Python 实现及系统单次 Echo；超时保留未知 |
| 服务识别 | nmap_services | 仅已观测开放 TCP 端口的轻量服务指纹，不接受用户指定的任意 NSE（版本识别可能使用内建脚本） |
| 服务识别 | ssh_banner | 自有协议实现，只读取 Banner，不登录 |
| 服务体检 | http_headers | HEAD，不跟随重定向，不保存正文/Cookie |
| 服务体检 | tls_certificate | 自有 TLS 库接口，证书信任、IP 匹配与时效；不是全密码套件审计 |
| 服务识别 | device_identity / nmap_smb_identity | HTTP/IPP 属性、SMB 系统声明，类型与角色分开保留 |
| 服务体检 | nuclei_checks | 模型为已观测 IP/端口选择项目模板 ID；具体配置问题、影响、建议与证据 |
| 服务体检 | service_audit | Redis、Memcached、MongoDB、Elasticsearch/OpenSearch、Docker 实际协议元数据访问控制检查，不读取业务记录或执行管理写操作 |
| 服务体检 | nuclei_baseline | 项目 SDK，嵌入 HEAD-only 配置规则；匹配是复核项，无匹配为未知 |
| 风险分析 | exposure_review | 确定性暴露面规则 + 服务体检汇总 + 输入证据引用 |
| 主机体检 | windows-health / linux-health | 独立本机 Skill，配置、账号、补丁等读数；Linux 可选 Lynis |

## 计划与恢复

新任务使用 `agentLoopVersion=3`，采集端上报工具能力。中心 AI 根据目标和每轮结果选择工具、补查、更换方法、询问用户或结束，不固定发现与风险复核顺序；步骤内部按保存游标处理多批目标。缺少有效模型决策时保留当前结果并暂停；旧任务保留兼容恢复，新任务没有固定计划回退。短期状态、同地点历史摘要及扩展边界见 [智能体架构](https://github.com/xnan13179/AgentPlatformServer/blob/featureLou/docs/agent-architecture.md)。

`domain/network/plan.py` 定义工具语义和执行边界；中心模型负责拆解目标与后续动作，不能扩大任务目标或端口。ARP、Nmap、ICMP、TCP、UDP、Naabu、ZMap 等由 AI 按结果择用，不要求全部运行。模型可选择 response_verify 补充独立 TCP/ICMP/UDP 复核；轻度与深度字段当前使用同一套能力。

`application/network_workflow.py` 保存计划来源、每步单元、游标、失败计数和原子输出。暂停/取消在当前单元返回后停止，返回证据仍保存；恢复跳过已保存单元。模型规划或决策无效时暂停，不自动选取第一项工具；可选工具缺失/权限不足/超时有独立记录。Nmap 深入检查放在 `tools/network/nse.py`，只允许固定脚本，结果判定在 `domain/network/nse_review.py`，不会执行任意脚本或漏洞利用。

SDK 与 CLI 调用放在 `tools/network/`；结果规则放在 `domain/network/`；图谱变更放在 `application/network_projection.py`。2D/3D 使用同一资产和边数据。节点 `observationState=candidate` 表示 DNS/缓存线索，`responded` 表示协议实际回复；后续弱线索不会降级已有回复。DNS 名称不能形成可达边，也不触发纯候选的体检结论；后续实际回复可升级该节点。Agent 到目标的可达边不能当作交换机、物理直连或完整网络路径。

## 覆盖与后续接入的边界

内网任务支持 RFC1918/回环 IPv4，外网任务使用中心固定的 IPv4 目标；网段任务每次最多 16,384 个地址，默认 160 个常见 TCP 端口、显式请求最多 1,024 个，按批执行；单独 TCP 模式仍限 256 个地址。HTTP/HTTPS 网址保留指定协议和端口，同时覆盖常见端口。端口可达不是漏洞验证；服务 Banner 是对端声明。没有主机凭证时，不把远端 Windows/Linux 的补丁和本机配置当作已检查。

为研究扩展方式，对照了 [Nmap 主机发现](https://nmap.org/book/man-host-discovery.html)、[服务检测](https://nmap.org/book/man-version-detection.html)、[XML 输出](https://nmap.org/book/output-formats-xml-output.html)、[Naabu](https://github.com/projectdiscovery/naabu)、[Nuclei SDK](https://github.com/projectdiscovery/nuclei/tree/dev/lib)、[ZMap](https://github.com/zmap/zmap)、[Lynis](https://cisofy.com/documentation/lynis/)。选择 SDK + 自有协议代码 + 独立源码工具适配，兼顾跨平台与工具能力。

研究但尚未接入：ProjectDiscovery httpx（HTTP 功能本轮由自有 HEAD 和 Nuclei SDK 覆盖）、OpenSCAP（需要平台内容包和本机权限）、SNMP/LLDP/设备 API（需要设备凭证及实际邻接记录）、Zeek（需要流量输入）。这些不出现在已执行结果中。CVE 模板、通用 UDP 端口扫描、IPv6、凭证式远程检查和物理拓扑尚待各自模块接入。当前 UDP 仅四种设备协议查询，不等同全 UDP 扫描。

客户端产品已删除模拟任务与资产生成逻辑；合成样例仅供 tests/fixtures 回归，旧演示会话隔离归档后从列表移除。普通测试注入合成采集器/子进程输出，不探测真实网络。

## 大网段执行与证据视图

`domain/network/batches.py` 将 ICMP/TCP 任务拆成每批最多 64 个地址，`application/network_execution.py` 最多 32 个并发地址。Nmap/Naabu/ZMap 外部发现每次最多 /25。对 /19 的主机地址覆盖为 8,190，排除最外层网络和广播地址，保留中间 /24 边界上的合法主机地址。每批结果持久化后推进游标，暂停/取消保留当前批次结果。

Nmap 每次最多四个 /25 子进程并行，每进程限制 128 次/秒；`-sT -Pn -p <请求端口>` 不以 Ping 作为前置，超时后保留已完整输出的主机和错误诊断。额外 `nmap_host_probes` 使用 `-sn` 独立发送多种原始探测，不作为 TCP 扫描的目标过滤器；当前 Windows 普通权限或缺少 Npcap 时跳过。`reason=user-set` 且无实际回应的地址不会登记。默认 160 个 TCP 端口，覆盖管理、Web、邮件、身份、数据库、中间件、容器和存储服务；单任务最多 1,024 个 TCP 端口，用户修改端口后不追加授权外端口。UDP 清单为 `udpPorts`，默认 `[137,1900,3702,5353]`，`[]` 可关闭；不把 UDP 服务混进后续 TCP 体检目标。

`tools/network/arp.py`、`udp_discovery.py`、`local_discovery.py`、`ws_discovery.py`、`dns_inventory.py`、`host_probes.py`、`nmap.py` 分离协议和工具。ARP 只限直连网段；Windows SendARP 可能从缓存返回。设备多播绑定实际来源 IP 和网卡，TTL=1；授权 /32 或实际 /19 的局部 /24 不会向整条链路广播。WSD 响应必须关联查询 MessageID，XML 禁止实体，XAddrs 仅作声明元数据；不抓取 SSDP LOCATION、不使用默认 SNMP community。实现对照 [WS-Discovery 1.1](https://docs.oasis-open.org/ws-dd/discovery/1.1/os/wsdd-discovery-1.1-spec-os.html)、[mDNS](https://www.rfc-editor.org/rfc/rfc6762)。防火墙、交换机/WLAN 客户端隔离、跨 VLAN 路由和部署位置都可能影响结果，工具未证实时不直接归因。

手工真实排查可运行 `python scripts/diagnose_discovery.py --ptr`，默认选主网卡完整 CIDR，也可 `--scope <已授权网段>`；记录保留在 `.local/validation-discovery/`。它不在普通测试入口中。普通测试只注入合成协议回复和子进程替身。

已有明确在线设备时，先运行 `python scripts/diagnose_peer.py --target <设备IP> --control <已知可达网关IP>`，对照 ARP、ICMP、原生 TCP、Nmap、Naabu 和 UDP；可不传 control。目标只能为单 IP，结果在 `.local/validation-known-peer/`。Windows ARP 记录来源网卡、来源 IP、实际 CIDR 和 SendARP 错误码；67 表示未收到 ARP 回复，1168 表示指定来源地址未找到。ICMP 记录错误码和报告者地址；不可达错误不算目标在线。定义参考 [Microsoft SendARP](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-sendarp)。不能把这些错误直接归因为设备离线或网络隔离。

Windows ICMP 直接使用系统 IcmpSendEcho 接口，无需抓包驱动；Linux 使用系统 Echo。邻居缓存先读一次、探测结束后再复核，以保留阻止 TCP/ICMP 但存在实际 ARP 缓存的设备线索。模型不能把缓存当作当前在线、把超时当作不存在。模型证据视图汇总各批次正响应与超时计数，完整逐地址记录保持在存储中，避免大量无响应明细挤掉后续证据。

模型视图按工具汇总完整覆盖计数，保留全部正响应及每种工具首末证据，压缩无响应批次与重复操作输出，避免较早的 ARP 批次挤掉后续 Nmap/UDP 结果。本机基线、服务体检证据不按无响应批次压缩。原始记录不修改；缺失能力只生成一条明确的跳过记录，不为每个地址重复启动失败工具。
