# AgentPlatformAgent · TraceGrid

TraceGrid 采集 Agent，支持 Windows 与 Linux。执行控制中心派发的工具计划、发现网络资源和进行本机/服务体检，保留本地证据并回传；开源 SDK、扫描工具与协议探测通过独立适配器接入。

Python 服务使用标准库，要求 Python 3.10+，无第三方 Python 运行依赖。可选工具需要单独构建，缺失时明确跳过。

全新拉取执行 `python scripts/setup.py --tools sdk`（Linux 用 `python3`），自动创建虚拟环境并从锁定源码构建 SDK。Nmap 等完整源码构建用 `--tools all`，依赖见 [工具子系统](tools/README.md)。只用内置协议可选 `--tools none`。安装不复制开发者的 `.local`，也不启动服务；由中心生成自己的身份配置，模板在 `config/worker.example.json`。

## 采集端启动（新架构默认入口）

本项目是分布式智能体的采集执行端。模型 API、对话、规划、逐步决策和集中任务存储由同级 `AgentPlatformServer` 控制中心承担；客户端只连接中心。各地点可以部署相同代码的多个 Agent 实例。

1. 在控制中心登记独立的 `agentId/siteId/networkId`，生成该 Agent 的私有配置；无需预填扫描网段。
2. 将配置通过受控方式放到当前项目 `.local/worker.json`。该文件包含中心地址和采集身份令牌，不含模型密钥或静态网络允许列表。
3. 在目标系统创建虚拟环境并启动：

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m tracegrid.worker
```

Linux 使用：

```bash
python3 -m venv .venv
.venv/bin/python -m tracegrid.worker
```

`python -m tracegrid` 默认也是采集模式。配置与中心初始化说明见 [控制中心 README](../AgentPlatformServer/README.md)。默认每 2 秒主动连接中心，回传原始证据；不监听外部命令端口。远程中心必须使用 HTTPS，回环联调可用 HTTP。

每个采集点同一时间执行一个任务，不同地点可并行。Agent 定期读取实际网卡和默认路由并上报中心，客户端从中心获取当前网络。开始或恢复扫描前再次读取本机网卡核对任务范围；若网段已经变化则保留记录、明确结束该任务并继续后续队列。旧任务不会自动改写目标。正常采集链路不需要模型密钥、不调用模型。

采集状态保存于 `.local/worker-data/`，待确认派发保存于 `.local/worker-data-dispatch/`。断网保留执行记录，恢复后重传；重启后从已保存游标继续，已确认的终态回传不会重复扫描。

## 与中心协作的智能体流程

网络任务通过 `agentLoopVersion=1` 声明逐步决策能力。中心先规划，再根据工具实际返回结果选择下一项依赖就绪的操作；采集端独立校验步骤、范围与端口，执行一个工具步骤并保存证据，再请求下一次决策。中心决策暂不可达时暂停并保存进度，连接恢复后继续，避免离线时自行增加动作。旧中心/旧任务保留原计划执行兼容路径。

采集端不直接调用模型，也不需要模型密钥。它负责操作系统接口、SDK/协议工具、主机体检 Skill、执行游标和证据回传；中心负责目标分解、工具安排、短期任务状态及同地点历史摘要。模型只能选择已注册的操作，不能向采集端注入任意 shell 文本。权限来自采集进程的实际启动账号。

资源发现、服务体检与风险复核是独立能力组合；已有适配器可直接接入执行器，因此当前未额外部署 MCP。此处不是外部 Skill/MCP 自动发现系统，后续扩展仍需注册工具、参数校验与结果适配。完整职责和恢复语义见 [智能体架构](../AgentPlatformServer/docs/agent-architecture.md)。

## 兼容旧版与历史数据

旧 `.local/data/`、密钥配置与证据不会自动删除。历史可由控制中心的 `scripts/import_legacy.py` 只读导入。原单机 HTTP/AI 入口保留为显式兼容模式：

```powershell
.venv\Scripts\python.exe -m tracegrid --standalone
```

原 `scripts/bootstrap.py` 仅用于此兼容模式。多地点部署请使用采集模式。旧模型与 HTTP 模块暂作兼容保留，中心与采集端正常运行无需互相导入项目代码。

## 资源发现与体检

网络任务读取 **Agent 部署主机** 的网卡、默认路由和真实掩码。用户选择默认私网 IP/CIDR 并填写需求后，中心确定默认端口和协议策略、将需求拆为多个原子操作，再逐步派发：

| 阶段 | 当前实现 |
| --- | --- |
| 资源发现 | ARP/邻居缓存、ICMP、TCP、Nmap、多播/广播、UDP NBNS/mDNS/SSDP/WS-Discovery、DNS 缓存与 PTR |
| 扩展发现 | 项目 Naabu SDK、具备权限时的 Nmap 原始报文发现、Linux ZMap |
| 服务识别 | Nmap 轻量指纹、SSH Banner |
| 服务体检 | HTTP HEAD 响应头、TLS 证书信任/IP 匹配/时效、项目 Nuclei HEAD 配置规则 |
| 风险分析 | 确定性暴露面规则、服务检查汇总、带证据引用的 AI 解读 |
| 本机配置体检 | Windows/Linux 独立 Skill，覆盖适用的防火墙、远程访问、账号、权限与补丁读数；Linux 可选 Lynis |

ARP、Nmap、ICMP、TCP、UDP 等发现方式独立执行，不先用 Ping 结果过滤目标。发现结果合并后再做适用的服务检查。每次新建或恢复任务会刷新网卡与 DNS；切换网络不会自动改写旧任务范围。

网络工作流只接受 RFC1918/回环 IPv4，每次最多 16,384 个地址、32 个 TCP 端口；默认 UDP 设备协议端口为 `137/1900/3702/5353`，程序化请求可传空列表关闭。大网段分批处理，单独 TCP 模式限 256 个地址。完整编排、工具和协议约束见 [网络架构](docs/network-architecture.md)；本机基线见 [体检架构](docs/health-architecture.md)。

端口可达不是漏洞验证，缓存和名称不是当前在线证明，无响应也不能证明设备不存在。网络可见范围受部署位置、路由、防火墙及 WLAN 配置影响。当前不提供全面漏洞验证、完整 CIS/STIG、远端凭证体检、自动蜜点部署或攻击归因。

## 跳过、暂停与失败恢复

- 工具不可用、当前平台不支持或没有适用目标时，保存跳过原因并继续后续步骤；例如没有 TLS 服务时直接跳过证书检查。
- 单个采集单元失败或超时会保留已有证据，后续单元和检查继续执行；跳过、未知项和超时都不计为检查通过。
- 暂停和取消在当前采集单元返回后停止，已返回证据仍保存。执行器重启后未结束任务变为暂停，可继续执行。
- 网络任务整体异常时，客户端可点击“重试失败步骤”。复用原计划和游标，不重跑完成步骤与已保存单元，错误和重试记录保留。
- 流程处理完毕后，若仍有探测缺口或模型分析失败，显示“部分完成”。任务存储损坏会显式报错，不删除历史数据。

采集模式将任务保存于 `.local/worker-data/`，通过 revision 快照向中心同步；`.local/data/` 仅用于旧单机兼容模式。`failure` 只保存失败阶段、异常类型和项目内代码位置，不保存异常原文、变量或密钥。

## 工具源码构建与迁移

默认构建项目维护的 Naabu/Nuclei Go SDK，依赖由 `go.mod` / `go.sum` 锁定，编译缓存与产物留在项目 `.local/`。需要 Go 编译器。

```powershell
.venv\Scripts\python.exe scripts\build_tools.py
.venv\Scripts\python.exe scripts\check_tools.py
.venv\Scripts\python.exe scripts\build_tools.py --target linux/amd64
.venv\Scripts\python.exe scripts\package_agent.py --target windows/amd64
.venv\Scripts\python.exe scripts\package_agent.py --target linux/amd64
```

Linux 下使用 `.venv/bin/python`。Nmap、ZMap 和 Lynis 的源码构建、Windows MSVC 依赖、运行权限与上游许可证见 [工具子系统](tools/README.md)。Nuclei 当前只执行嵌入的 HEAD 配置规则，未启用全量 CVE 模板。

迁移输出为 `bundle/tracegrid-<平台>-<架构>/`，Linux 另有保留执行权限的压缩包。迁移包包含代码、Skill 和对应平台工具，不复制 API Key、通信令牌、任务证据、源码缓存或虚拟环境。目标机重新初始化配置；跨平台编译不代表已经完成目标环境验收。

## 项目结构

```text
tracegrid/
  domain/                  范围、计划依赖、状态与确定性规则
  application/             原子任务编排、暂停恢复、失败定位和证据投影
  tools/                   系统采集、协议探测与外部工具适配
  worker/                  中心连接、派发持久化、命令同步与证据重传
  model/                   旧单机兼容模式；正常采集入口不加载
  storage/                 原子持久化与恢复
  transport/               本机 HTTP 接口
  config.py                私有配置加载
skills/                    主机与网络体检能力定义
tools/sdk/                 项目 Go SDK、锁定依赖与嵌入规则
tools/manifest.json        上游源码、版本与校验信息
scripts/                   初始化、构建、启动、打包和手工诊断
deploy/                    Linux 服务模板
docs/                      架构与部署说明
tests/                     合成采集、模型、协议和恢复回归
```

旧单机兼容模式接口包括 `GET /v1/status`、`POST /v1/runs`、`GET /v1/runs/{id}`、`POST /v1/runs/{id}/commands`、`POST /v1/runs/{id}/chat` 和 `POST /v1/chat`。聊天请求中的 `question` 为用户需求，`context` 为只读界面上下文；响应含 `text`、更新后的 `run` 与本轮 `startedRuns`，`/v1/chat` 保留兼容字段 `answer`。全部要求本机 Bearer 令牌，只接受回环客户端，不提供浏览器 CORS。

## 验证

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -v
```

普通测试注入合成采集和模型回复，不读取私有配置、不访问模型、不扫描真实网络。

以下为手动触发的真实检查，按需要单独执行：

| 脚本 | 用途 |
| --- | --- |
| `scripts/smoke_local.py --ai` | 已运行服务的本机回环采集与真实模型联调 |
| `scripts/smoke_chat.py --execute-diagnostic` | 独立保存真实模型拒答与本机主机信息命令调用证据，不扫描网络 |
| `scripts/smoke_sdk.py` | Naabu/Nuclei SDK 对临时回环 HTTP 服务的验证 |
| `scripts/smoke_network.py --scope <已授权IP或CIDR> --ai` | 完整网络发现与体检，`--ai` 启用真实模型 |
| `scripts/diagnose_discovery.py --scope <已授权CIDR> --ptr` | 设备广播/多播和 DNS 发现诊断 |
| `scripts/diagnose_peer.py --target <设备IP> --control <网关IP>` | 对比已知设备与可达参考地址的多种发现结果 |

旧单机 smoke 脚本仅用于显式兼容模式。多地点集成回归在 Server 项目的 tests 中执行。真实诊断结果保留在 Git 忽略的 `.local/validation-*/`。配置、用户数据、依赖缓存、编译产物、迁移包和虚拟环境均不提交到 Git。
