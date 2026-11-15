# 内网资源发现与服务体检

输入已确认的 IPv4 范围、端口和用户检查需求。模型从注册的原子操作中生成计划；计划必须先做 TCP 观测再进行服务体检，运行时重新校验工具、顺序、范围和端口。

- neighbor_inventory / neighbor_refresh：探测前后读取真实邻居缓存，缓存不保证当前在线。
- dns_cache / dns_ptr：读取系统 A 记录缓存、通过操作系统配置的解析器查询授权地址的 PTR，最多 32 查询/秒；reverseDns=false 时关闭。仅登记名称线索，不作为在线证明，不生成可达边，不对纯 DNS 候选给出已体检结论。
- local_discovery：绑定正确网卡，TTL=1 查询 WS-Discovery、mDNS、SSDP、NBNS 广播/多播；仅授权范围完整覆盖真实直连 CIDR 时执行，回复地址仍必须在范围内。
- nmap_host_probes：独立 SYN/ACK、ICMP Echo/Timestamp/Address-mask 与授权 UDP 探测；Linux 需要 CAP_NET_RAW，Windows 需要管理员权限和 Npcap。缺少条件明确跳过，不冒充执行。
- arp_probe：直连网段主动地址解析。Windows SendARP 不依赖 Npcap，可能命中系统缓存；Linux packet socket 需要 CAP_NET_RAW，验证 ARP 回复目标。代理 ARP 不能当作多台独立设备的证明。
- nmap_discovery：项目内 Nmap 对全部授权地址执行 `-sT -Pn` 多端口扫描，不以 Ping 结果筛选。每个进程最多 /25、最多四进程并行；只合并实际开放/拒绝响应，`user-set` 的假定在线不算发现。超时保留已完成 XML 主机和诊断。
- naabu_discovery：优先项目 Go SDK，用 TCP Connect 限速发现，未构建 SDK 时可使用上游 CLI。
- zmap_discovery：Linux 源码构建工具，只在已授权范围按端口限速 SYN，不用于回环地址。
- icmp_echo：每个地址单次 Echo，Windows 使用原生系统接口；分批并发，未响应保留未知。
- tcp_connect：每批最多 64 地址的并发原生 TCP 观测，超时保留未知，不宣称主机不存在。
- udp_discovery：对每个授权地址独立单播查询 NBNS/137、SSDP/1900、WS-Discovery/3702、mDNS/5353；只使用请求允许的端口，可关闭。验证精确来源 IP 与协议，允许 SSDP/WSD 的临时回复源端口；不跟随设备返回 URL、不尝试凭证。广播/多播由 local_discovery 独立控制范围。
- nmap_services：对已观测资产的开放端口执行轻量服务识别，不接受用户指定的任意 NSE；轻量版本检测可使用 Nmap 内建版本脚本。
- http_headers：HTTP HEAD，不跟随重定向、不读取正文或 Cookie。
- tls_certificate：按 IP 与系统信任库验证 TLS 和证书时效，私有 CA/域名不匹配仅列为复核。
- ssh_banner：只读取 SSH Banner，不尝试登录。
- nuclei_baseline：优先项目 Go SDK，只执行内置 HEAD 配置规则，禁止自动下载或执行全量模板；无匹配不是通过。
- exposure_review：暴露面和服务规则复核，不把版本或端口推断为漏洞。

每次执行保留工具证据、结果状态和检查项。缺失工具明确标记，模型规划失败明确使用基线计划。原生检查不自动代替外部工具成功记录。禁止任意命令、认证尝试、配置修改或扩大范围。
默认 TCP 清单包含 32 个常见服务器、数据库、Windows、打印机和设备服务端口；用户可改为自定义清单。大网段不再跳过 Nmap，ARP、Nmap、ICMP、UDP、TCP 独立发现，不是先 ping 通才继续。UDP 开放记录不会误当成 TCP 服务体检端口。缓存、解析、实际协议回复保留各自证据语义；没有结果不能宣称网段只有本机，也不能断言客户端隔离已确认。
拓扑只表示有依据的资产与 Agent ICMP/TCP 探测可达关系；不推断交换机/物理链路。Windows/Linux 主机配置基线与网络服务体检为独立 Skill。

构建和迁移由 `scripts/build_tools.py` / `scripts/package_agent.py` 管理。SDK 源码在 `tools/sdk/`，与 Python 工具适配及领域规则分目录；编译产物在 `.local/tools/`，迁移包中放在 `tools/bin/`。
