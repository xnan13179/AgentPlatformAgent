# AgentPlatformAgent · TraceGrid

TraceGrid 采集 Agent，支持 Windows 与 Linux。执行控制中心派发的工具计划、发现网络资源和进行本机/服务体检，保留本地证据并回传；开源 SDK、扫描工具与协议探测通过独立适配器接入。

Python 服务使用标准库，要求 Python 3.10+，无第三方 Python 运行依赖。可选工具需要单独构建，缺失时明确跳过。

本分支是 `feat/yunfan`。它在同事的采集端上补了 macOS 本机联调：用 `route` 和 `ifconfig` 读取网卡，用系统 `ping` 做 ICMP（macOS 的 `-W` 按毫秒，至少等 1 秒），用一次发往 9 号端口的 UDP 触发邻居表后再读 `arp -n`。Nmap 使用本机已经安装的程序，不在仓库里保存扫描结果。

全新拉取执行 `python scripts/setup.py --tools sdk`（Linux 用 `python3`），自动创建虚拟环境并从锁定源码构建 SDK。Nmap 等完整源码构建用 `--tools all`，依赖见 [工具子系统](tools/README.md)。只用内置协议可选 `--tools none`。安装不复制开发者的 `.local`，也不启动服务；由中心生成自己的身份配置，模板在 `config/worker.example.json`。

## macOS 上和网页、控制中心一起拉起

三个仓库放在同级目录，都检出 `feat/yunfan`。先按控制中心仓库的 README 初始化并启动中心，再启动本采集端，最后启动网页。需要 Python 3.10 以上和本机 Nmap。macOS 上可以用 Homebrew 安装 Nmap，并确认 `nmap` 在 `PATH` 里。

```sh
git clone --branch feat/yunfan https://github.com/xnan13179/AgentPlatformAgent.git
cd AgentPlatformAgent
python3 scripts/setup.py --tools none
```

控制中心的 `scripts/bootstrap.py --worker-profile` 会写好本目录的 `.local/worker.json`。这个文件有连接令牌，不要提交。模型密钥留在控制中心，采集端不保存密钥。

没有配模型、或希望模型没有给出有效下一步时仍按内置计划继续时，采集端和控制中心使用同一个环境变量：

```sh
TRACEGRID_BASELINE_WITHOUT_MODEL=1 .venv/bin/python -m tracegrid.worker
```

不带这个变量时，采集端只执行模型生成的计划。带上之后，才接受来源是 `baseline` 的内置计划和下一步。采集记录写在 `.local/worker-data/`，同样不要提交。一台机器同一个采集身份只跑一个采集进程。

## 获取代码与部署准备

本项目是分布式智能体的采集执行端。模型 API、对话、规划、逐步决策和集中任务存储由同级 `AgentPlatformServer` 控制中心承担；客户端只连接中心。各地点可以部署相同代码的多个 Agent 实例。

Windows 与 Linux 服务部署沿用下面的步骤，克隆时把分支换成本分支 `feat/yunfan`。准备 Git、Python 3.10+；构建 Naabu/Nuclei SDK 还需要 Go，工具链版本由仓库 `go.mod` 约束。首次构建需要下载源码与依赖。

```powershell
git clone --branch feat/yunfan https://github.com/xnan13179/AgentPlatformAgent.git
cd AgentPlatformAgent
```

每个采集点在中心登记独立 `agentId/siteId/networkId`；中心生成的专属配置放到本项目 `.local/worker.json`。该文件包含中心地址和采集令牌，不含模型密钥，也不需要手工填写扫描网段。全新拉取不带 `.local`，须初始化后再运行。

## Windows 本地部署

在 Agent 根目录准备环境和 SDK：

```powershell
python scripts/setup.py --tools sdk
```

本机联调时先在同级 Server 项目初始化并启动中心，由中心直接生成本项目配置：

```powershell
cd ..\AgentPlatformServer
python scripts/setup.py
.\.venv\Scripts\python.exe scripts\bootstrap.py --worker-profile ..\AgentPlatformAgent\.local\worker.json
.\.venv\Scripts\python.exe -m tracegrid_server
```

在另一个终端进入 Agent 目录执行：

```powershell
.\.venv\Scripts\python.exe scripts\check_tools.py
.\.venv\Scripts\python.exe -m tracegrid.worker
```

之后启动客户端，在“检查连接”中确认 Agent 在线及网段正确。连接远程中心时，直接使用该中心交付的 Agent 配置，不要另外在本机初始化一套中心。

只运行内置协议采集可用 `python scripts/setup.py --tools none`，此时未构建的工具会明确跳过。`--tools sdk` 只构建 Naabu/Nuclei SDK；Windows 还需 Nmap 时运行 `python scripts/setup.py --tools all`，要求 CMake 和 Visual Studio 2022 C++ 工具链。部分原始报文模式仍取决于系统驱动与运行权限，当前进程的实际能力会报告给中心。

## Linux 采集点部署

以下以 Debian/Ubuntu、systemd 和 `/opt/tracegrid-agent` 为例。准备 Python 3.10+、Go；中心必须已通过 HTTPS 对该地点可达。按实际环境安装 Go，其余基础依赖可执行：

```bash
sudo apt-get update
sudo apt-get install python3 python3-venv git
sudo git clone --branch feat/yunfan https://github.com/xnan13179/AgentPlatformAgent.git /opt/tracegrid-agent
sudo useradd --system --user-group --home-dir /opt/tracegrid-agent --shell /usr/sbin/nologin tracegrid
sudo chown -R tracegrid:tracegrid /opt/tracegrid-agent
cd /opt/tracegrid-agent
sudo -u tracegrid python3 scripts/setup.py --tools sdk
```

`tracegrid` 账号已存在时跳过 `useradd`，并确保该账号可执行 Go。由中心管理员登记本站点，交付专属身份文件；假设它已通过受控方式放在本机 `/tmp/office-a.json`：

```bash
sudo install -d -m 700 -o tracegrid -g tracegrid /opt/tracegrid-agent/.local
sudo install -m 600 -o tracegrid -g tracegrid /tmp/office-a.json /opt/tracegrid-agent/.local/worker.json
sudo -u tracegrid .venv/bin/python scripts/check_tools.py
sudo install -m 644 deploy/tracegrid-collector.service /etc/systemd/system/tracegrid-collector.service
sudo systemctl daemon-reload
sudo systemctl enable --now tracegrid-collector
sudo systemctl status tracegrid-collector --no-pager
```

使用其他项目路径时，同步修改服务模板的 `WorkingDirectory`、`ExecStart` 和 `ReadWritePaths`。默认以普通服务账号运行；原始报文扫描和部分系统审计需要对应权限，可由管理员按实际部署调整服务账号及权限。没有权限的检查记录为跳过或未知，不能算作通过。日志使用 `sudo journalctl -u tracegrid-collector -n 100 --no-pager` 查看。

如需一并从源码构建 Nmap、ZMap、Lynis，先安装编译依赖，再构建完整工具组：

```bash
sudo apt-get install build-essential cmake pkg-config libpcap-dev libgmp-dev libjson-c-dev libunistring-dev libssl-dev
sudo -u tracegrid python3 scripts/setup.py --tools all
sudo -u tracegrid .venv/bin/python scripts/check_tools.py
sudo systemctl restart tracegrid-collector
```

若只想前台联调，先停止同身份的服务，再在 Agent 根目录运行 `.venv/bin/python -m tracegrid.worker`。Windows 与 Linux 的虚拟环境和工具产物分别构建；不要直接复制 Windows 的 `.venv` 到 Linux。工具源码构建细节见 [工具子系统](tools/README.md)。

## 连接与多地点运行

`python -m tracegrid` 默认也是采集模式；模块参数应为 `-m tracegrid.worker`，不能写成 `-m .\tracegrid\`。配置生成和远程中心部署见 [控制中心 README](https://github.com/xnan13179/AgentPlatformServer/blob/feat/yunfan/README.md)。默认每 2 秒主动连接中心，回传原始证据；不监听外部命令端口。远程中心使用 HTTPS 并校验证书，回环联调可用 `http://127.0.0.1:8766`。

每个地点使用独立 Agent 身份；同身份同时只运行一个进程。同主机多实例需通过 `TRACEGRID_WORKER_CONFIG` 指定不同私有配置，并在各配置中设置不同 `dataDir`，避免共用执行游标。各地点可以使用重叠私网地址，由 `siteId/networkId` 隔离。中心新增身份后需要重启加载，客户端点击“检查连接”获取更新。

每个采集点同一时间执行一个任务，不同地点可并行。Agent 定期读取实际网卡和默认路由并上报中心，客户端从中心获取当前网络。开始或恢复扫描前再次读取本机网卡核对任务范围；若网段已经变化则保留记录、明确结束该任务并继续后续队列。旧任务不会自动改写目标。正常采集链路不需要模型密钥、不调用模型。

采集状态保存于 `.local/worker-data/`，待确认派发保存于 `.local/worker-data-dispatch/`。断网保留执行记录，恢复后重传；重启后从已保存游标继续，已确认的终态回传不会重复扫描。

## 与中心协作的智能体流程

采集端通过 `agentLoopVersion=2` 声明网络与主机原子检查的逐步决策能力。中心 AI 先拆解目标，再根据工具实际结果选择下一项依赖就绪的操作；发现结果及每项服务检查结果回传后，AI 重新规划剩余检查。采集端独立校验步骤、范围与端口，执行并保存证据，再请求下一次决策。新任务没有有效模型规划或决策就暂停。本分支只有在 `TRACEGRID_BASELINE_WITHOUT_MODEL=1` 时才接受内置计划；恢复后沿已有证据继续。旧任务只为保留历史恢复语义而兼容，不代表新任务可绕过模型。升级时应同时更新 Server 和 Agent，旧采集端不能领取新闭环任务。

采集端不直接调用模型，也不需要模型密钥。它负责操作系统接口、SDK/协议工具、主机体检 Skill、执行游标和证据回传；中心负责目标分解、工具安排、短期任务状态及同地点历史摘要。模型只能选择已注册的操作，不能向采集端注入任意 shell 文本。权限来自采集进程的实际启动账号。

资源发现、服务体检与风险复核是独立能力组合；已有适配器可直接接入执行器，因此当前未额外部署 MCP。此处不是外部 Skill/MCP 自动发现系统，后续扩展仍需注册工具、参数校验与结果适配。完整职责和恢复语义见 [智能体架构](https://github.com/xnan13179/AgentPlatformServer/blob/feat/yunfan/docs/agent-architecture.md)。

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
| 补充复核 | AI 可选择 response_verify，对未响应地址独立执行较长等待的 TCP/ICMP/UDP，最多一次，不扩大网段或端口 |
| 服务识别 | Nmap 轻量指纹、SSH Banner |
| 设备画像 | Nmap 产品/版本/设备声明、SMB 系统与计算机名、HTTP 标题/产品头、IPP 打印机型号；保留识别依据与推测状态 |
| 服务体检 | HTTP 页面防护、TLS 信任/IP 匹配/时效、SSH/SMB/TLS/RDP 协议配置、Redis 信息访问、Nuclei 指定资产问题规则 |
| 深入服务检查 | Nmap 固定 NSE：SMB 协议/签名、SSH 算法/公钥、TLS 套件、MySQL/Redis 信息、RDP 加密协商、MS17-010 检测 |
| 风险分析 | 确定性暴露面规则、服务检查汇总、带证据引用的 AI 解读 |
| 本机配置体检 | Windows/Linux 独立 Skill，覆盖适用的防火墙、远程访问、账号、权限与补丁读数；Linux 可选 Lynis |

ARP、Nmap、ICMP、TCP、UDP 等发现方式独立执行，不先用 Ping 结果过滤目标。发现结果合并后再做适用的服务检查。每次新建或恢复任务会刷新网卡与 DNS；切换网络不会自动改写旧任务范围。

网络工作流只接受 RFC1918/回环 IPv4，每次最多 16,384 个地址、32 个 TCP 端口；默认 UDP 设备协议端口为 `137/1900/3702/5353`，程序化请求可传空列表关闭。大网段分批处理，单独 TCP 模式限 256 个地址。完整编排、工具和协议约束见 [网络架构](docs/network-architecture.md)；本机基线见 [体检架构](docs/health-architecture.md)。

端口可达不是漏洞验证，缓存和名称不是当前在线证明，无响应也不能证明设备不存在。网络可见范围受部署位置、路由、防火墙及 WLAN 配置影响。NSE 检测只覆盖已选脚本；不提供全量 CVE、完整 CIS/STIG、远端凭证体检、自动蜜点部署或攻击归因。TLS 密码套件枚举会反复握手，上游分类含 intrusive；由 AI 按实际服务与检查需求选择，不宣称所有检查都是被动读取。具体清单、来源与局限见 [深入体检说明](https://github.com/xnan13179/AgentPlatformServer/blob/feat/yunfan/docs/deep-inspection.md)。

## 跳过、暂停与失败恢复

- 工具不可用、当前平台不支持或没有适用目标时，保存跳过原因并继续后续步骤；例如没有 TLS 服务时直接跳过证书检查。
- 单个采集单元失败或超时会保留已有证据，后续单元和检查继续执行；跳过、未知项和超时都不计为检查通过。
- 暂停和取消在当前采集单元返回后停止，已返回证据仍保存。执行器重启后未结束任务变为暂停，可继续执行。
- 网络任务整体异常时，客户端可点击“重试失败步骤”。复用原计划和游标，不重跑完成步骤与已保存单元，错误和重试记录保留。
- 流程处理完毕后若仍有探测缺口，显示“部分完成”。中心模型规划、决策或分析失败时暂停，修复后点击继续，工具证据保持不变。任务存储损坏会显式报错，不删除历史数据。
- 网络发现收尾时，AI 派发 `response_verify`，只补充复核已发现但尚未收到有效响应的地址，不重新遍历所有静默地址。每个地址分别保存“收到响应 / 已探测未响应 / 探测受限”及证据引用；缺少探测记录时明确记录缺口并标为部分完成。仅有缓存或名称的地址记录保留并说明来源，不视作已证实在线资源；历史记录不会自动补造探测结果。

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

Linux 下使用 `.venv/bin/python`。Nmap、ZMap 和 Lynis 的源码构建、Windows MSVC 依赖、运行权限与上游许可证见 [工具子系统](tools/README.md)。Nuclei SDK v2 内嵌项目维护的专项规则，由 AI 为已观测端点选择明确模板 ID；不会自动下载或执行全量 CVE 模板。

迁移输出为 `bundle/tracegrid-<平台>-<架构>/`，Linux 另有保留执行权限的压缩包。迁移包包含代码、Skill 和对应平台工具，不复制 API Key、通信令牌、任务证据、源码缓存或虚拟环境。目标机重新初始化配置；跨平台编译不代表已经完成目标环境验收。


## 本轮资产问题体检

“问题”不限于 CVE：包括旧协议、弱算法、签名未强制、证书异常、信息暴露和访问控制问题。报告给出实际观测、可能影响、处理建议、端口与证据。保留端口暴露的分析、建议和待复核等级，与专项问题分别展示；端口复核项进入风险统计，但不能当作已确认漏洞。未检查、工具失败、未命中不会被写成资产安全。

- 复用 Nmap 的 SMB/SSH/TLS/数据库/RDP 专项脚本，将实际输出分解为独立问题，保留高、中、低严重程度；MS17-010 检测保留脚本返回的 CVE，不根据端口猜 CVE。
- 新增 `device_identity`（HTTP/IPP）和 `nmap_smb_identity`。设备类型、产品版本、型号和服务角色分开保存；Desktop 等名称归类为主机；类型冲突或依据不足默认显示电脑主机，原始可信状态保留。IPP 虚拟打印服务不直接认作实体打印机。
- 新增 `nuclei_checks`：本项目四个小规则分别检测 Git 元数据、目录索引、Spring Actuator 环境信息、PHP 诊断页。每项只请求目录中声明的固定路径，不读取 Git 对象、不提交打印任务，不保存响应正文或环境变量值。
- 中心在观察服务后选择具体 `target / port / templateIds`；Agent 校验这些端点确实已发现且适用。规则目录为 `tools/sdk/nuclei/templates/catalog.json`，源码随项目和部署包迁移，SDK 构建时嵌入。

本轮不安装 Greenbone/OpenVAS，不需要 Docker，也没有新增服务或 MCP。尚未实现 SNMP 凭证查询、全量 CVE 库、任意 Web 路径遍历和远程 SSH/WinRM 主机审计。网络检查无法替代目标主机的补丁、账号和完整配置采集。

已有部署升级时，更新三个项目，重新构建 Nuclei SDK：

```powershell
.venv/Scripts/python.exe scripts/build_tools.py --tools nuclei
```

Linux 使用 `.venv/bin/python`。旧 SDK 不支持新模板参数；若本地有 Nuclei CLI，则适配器可使用相同项目规则执行，否则明确跳过并提示重建。更新后重启自己运行的中心和 Agent，客户端重新构建；历史证据不会被重新解释成新检查结果。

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
