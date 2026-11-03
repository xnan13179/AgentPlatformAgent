# AgentPlatformAgent · TraceGrid

TraceGrid 独立 Agent 后台，支持 Windows 本机联调与 Linux 部署。Python 负责需求规划、任务编排、工具调度、证据存储和 HTTP 接口；开源 SDK、扫描工具与协议探测通过独立适配器接入，客户端负责展示。

Python 服务使用标准库，要求 Python 3.10+，无第三方 Python 运行依赖。可选工具需要单独构建，缺失时明确跳过。

## 快速启动

在本项目根目录执行，首次初始化会交互询问中转站 API Key，也可以预先设置 `OPENAI_API_KEY`。

### Windows

```powershell
python -m venv .venv
.venv\Scripts\python.exe scripts\bootstrap.py
.venv\Scripts\python.exe -m tracegrid
```

也可运行 `powershell -ExecutionPolicy Bypass -File scripts/start.ps1`。无需激活虚拟环境，直接使用项目解释器即可。

### Linux

```bash
python3 -m venv .venv
.venv/bin/python scripts/bootstrap.py
.venv/bin/python -m tracegrid
```

也可运行 `bash scripts/start.sh`。虚拟环境需要在目标机器重新创建，不能直接从 Windows 复制。systemd 和客户端连接说明见 [Linux 部署](docs/linux-deployment.md)。

`-m` 后面必须是模块名 `tracegrid`，不要写成 `-m .\tracegrid\` 或直接运行包目录，否则相对导入无法正常工作。

## 配置与客户端连接

初始化生成两个 Git 忽略的私有文件，已有配置不会被覆盖：

| 文件 | 用途 |
| --- | --- |
| `.local/settings.json` | 模型地址、模型名、API Key、本机服务令牌与端口 |
| `.local/client.json` | 仅包含回环服务地址和通信令牌，供 Electron 主进程读取 |

默认监听 `http://127.0.0.1:8765`。同级 AgentPlatformClient 会自动读取本机通信配置；部署在其他位置时，可通过客户端的 `TRACEGRID_AGENT_PROFILE` 指定 `client.json` 路径。

模型使用可配置的 Responses 中转接口，默认地址为 `https://api.ovooo.cfd/v1`，模型为 `gpt-6.1-sol`，推理强度 `high`，`store=false`。可以在私有配置中修改，重启服务生效。Codex 的插件、notify 和执行权限设置不属于模型 API 参数。

任务证据会发送给配置的中转站进行分析。模型不能执行任意命令、追加目标或扩大已经确认的扫描范围；模型不可用时仍保留采集和规则结果，并明确标记分析未完成或基线计划回退。模型密钥不传给客户端渲染进程，也不写入任务记录。

## 资源发现与体检

网络任务读取 **Agent 部署主机** 的网卡、默认路由和真实掩码。用户确认私网 IP/CIDR 与端口后，Agent 将需求拆为多个原子操作：

| 阶段 | 当前实现 |
| --- | --- |
| 资源发现 | ARP/邻居缓存、ICMP、TCP、Nmap、多播/广播、UDP NBNS/mDNS/SSDP/WS-Discovery、DNS 缓存与 PTR |
| 扩展发现 | 项目 Naabu SDK、具备权限时的 Nmap 原始报文发现、Linux ZMap |
| 服务识别 | Nmap 轻量指纹、SSH Banner |
| 服务体检 | HTTP HEAD 响应头、TLS 证书信任/IP 匹配/时效、项目 Nuclei HEAD 配置规则 |
| 风险分析 | 确定性暴露面规则、服务检查汇总、带证据引用的 AI 解读 |
| 本机配置体检 | Windows/Linux 独立 Skill，覆盖适用的防火墙、远程访问、账号、权限与补丁读数；Linux 可选 Lynis |

ARP、Nmap、ICMP、TCP、UDP 等发现方式独立执行，不先用 Ping 结果过滤目标。发现结果合并后再做适用的服务检查。每次新建或恢复任务会刷新网卡与 DNS；切换网络不会自动改写旧任务范围。

网络工作流只接受 RFC1918/回环 IPv4，每次最多 16,384 个地址、32 个 TCP 端口；默认 UDP 设备协议端口为 `137/1900/3702/5353`，可关闭。大网段分批处理，单独 TCP 模式限 256 个地址。完整编排、工具和协议约束见 [网络架构](docs/network-architecture.md)；本机基线见 [体检架构](docs/health-architecture.md)。

端口可达不是漏洞验证，缓存和名称不是当前在线证明，无响应也不能证明设备不存在。网络可见范围受部署位置、路由、防火墙及 WLAN 配置影响。当前不提供全面漏洞验证、完整 CIS/STIG、远端凭证体检、自动蜜点部署或攻击归因。

## 跳过、暂停与失败恢复

- 工具不可用、当前平台不支持或没有适用目标时，保存跳过原因并继续后续步骤；例如没有 TLS 服务时直接跳过证书检查。
- 单个采集单元失败或超时会保留已有证据，后续单元和检查继续执行；跳过、未知项和超时都不计为检查通过。
- 暂停和取消在当前采集单元返回后停止，已返回证据仍保存。执行器重启后未结束任务变为暂停，可继续执行。
- 网络任务整体异常时，客户端可点击“重试失败步骤”。复用原计划和游标，不重跑完成步骤与已保存单元，错误和重试记录保留。
- 流程处理完毕后，若仍有探测缺口或模型分析失败，显示“部分完成”。任务存储损坏会显式报错，不删除历史数据。

任务存储在 `.local/data/`，通过 revision 快照同步。`failure` 只保存失败阶段、异常类型和项目内代码位置，不保存异常原文、变量或密钥。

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
  model/                   Responses 通信、结构化规划和只读证据解读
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

接口包括 `GET /v1/status`、`POST /v1/runs`、`GET /v1/runs/{id}`、`POST /v1/runs/{id}/commands`、`POST /v1/runs/{id}/chat` 和 `POST /v1/chat`。全部要求本机 Bearer 令牌，只接受回环客户端，不提供浏览器 CORS。

## 验证

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -v
```

普通测试注入合成采集和模型回复，不读取私有配置、不访问模型、不扫描真实网络。

以下为手动触发的真实检查，按需要单独执行：

| 脚本 | 用途 |
| --- | --- |
| `scripts/smoke_local.py --ai` | 已运行服务的本机回环采集与真实模型联调 |
| `scripts/smoke_sdk.py` | Naabu/Nuclei SDK 对临时回环 HTTP 服务的验证 |
| `scripts/smoke_network.py --scope <已授权IP或CIDR> --ai` | 完整网络发现与体检，`--ai` 启用真实模型 |
| `scripts/diagnose_discovery.py --scope <已授权CIDR> --ptr` | 设备广播/多播和 DNS 发现诊断 |
| `scripts/diagnose_peer.py --target <设备IP> --control <网关IP>` | 对比已知设备与可达参考地址的多种发现结果 |

真实诊断结果保留在 Git 忽略的 `.local/validation-*/`。配置、用户数据、依赖缓存、编译产物、迁移包和虚拟环境均不提交到 Git。
