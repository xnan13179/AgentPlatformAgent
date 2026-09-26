# AgentPlatformServer

## 独立 Windows Agent：只读采集第一版

新增 Go Agent 程序及专用身份/命令协议。客户端“服务端任务 → 执行节点”创建接入身份，在目标 Windows 机器运行 Agent 完成注册，再选择该节点下发采集任务。服务端不必与采集机器同机；原有 Worker 本机采集仍保留。完整构建、接入和恢复说明见 [agent/README.md](agent/README.md)。

接入码有效 15 分钟；Agent 使用独立凭据，不能访问管理接口或其他节点任务。TLS 远程连接，Windows DPAPI 加密本机状态，逐步回传和原子保存，上传确认丢失可幂等重传。在线状态、身份撤销、60 秒命令期限和单步人工重试已经接入客户端。API/Worker 需重启以创建新增开发表 `agents`、`agent_commands`；正式数据库迁移仍待实现。

本版仅实现网卡、路由、邻居缓存采集。尚无 mTLS、Windows 服务安装、自动升级或真实蜜点部署。Agent 不读取 Server `.env`，也不持有开发管理令牌和模型密钥。CI 在 Windows/Linux 运行 Go 单元测试与实际 Python API 重启联调，并交叉构建 Windows EXE。

## 0.7.0：真实 TCP 采集与可选模型分析

在 API、Worker 各自终端使用同一授权白名单启动：`scripts/start-api.ps1 -AllowedCidrs '你的网段'`、`scripts/start-worker.ps1 -AllowedCidrs '你的网段'`。未配置白名单时真实采集入口拒绝创建任务。客户端“服务端任务 → 真实 TCP 采集”填写目标与端口，预检并确认后开始，最多 64 个 IPv4 目标、8 个端口。

采集仅建立 TCP 连接，按实际处理台数推进；超时保留为缺口，不生成虚构连线或漏洞结论。可暂停、继续、取消；已保存资产、逐台结果和报告保留。

批次 AI 分析由独立通道运行。仅在启动任务时选择并允许发送观测后启用；API 与 Worker 启动时自动读取根目录 `.env` 中的 `SILICONFLOW_API_KEY` 和 `SILICONFLOW_MODEL`，也可由进程环境设置。默认本地规则分析。模型生成片段持续保存，失败可只重试分析，引用与结束状态校验不通过不会标记成功。真实密钥未用于自动测试。

完整配置、超时与未实现范围见相邻 Doc 仓库 `milestones/0.7.0-tcp-collection.md`。API 的 `/api/v1/collections/preview` 只预检，`/api/v1/collections` 才创建采集任务。TCP 采集仍由能访问目标网段的 Worker 执行；独立 Go Agent 当前提供 Windows 表项采集，见上方新章节。

## Windows 本机网络采集

新增 `/api/v1/inventories/preview` 与 `/api/v1/inventories`，需要同机 Windows API / Worker 与 `HONEYAGENT_ALLOWED_CIDRS` 保存白名单。客户端先预检位置和范围，确认后按网卡、路由、邻居缓存三步执行。每步结果独立保存，暂停/取消/重启可恢复，失败步骤通过命令接口 `action=retry`、`stepId`、requestId、expectedVersion 单独重试，最多三次。

采集器只读固定 Windows 网络命令，不主动探测、登录或修改主机；路由与 ARP 不生成物理直连关系。新增观测 `routes` 保存配置依据，ARP 保留接口与缓存状态。普通测试只使用合成记录。

本模式的分析使用本地规则，不外发模型；独立 Agent 使用另一组接入与任务接口。采集/归一化在 `windows_inventory.py`，状态与事务在 `inventory_store.py`，与客户端 UI 分离。升级需重启 API 与 Worker；新增开发表 `inventory_runs`，生产数据库仍需正式迁移。完整说明见 Doc `milestones/windows-local-inventory.md`。

## 本机模型配置

首次使用时复制 `.env.example` 为 `.env`，填写密钥和完整模型 ID（例如 `Qwen/Qwen3-8B`）。已有 `.env` 不要覆盖。文件仅保留在本机、已被 Git 忽略；模板中的密钥为空。

支持 `SILICONFLOW_API_KEY`、`SILICONFLOW_MODEL`、`HONEYAGENT_ALLOWED_CIDRS` 三个变量。授权地址使用逗号分隔；未配置时禁止真实 TCP 采集。该解析器接受 UTF-8、空行、整行注释及字面量单/双引号，不执行命令、不展开变量、不接受行尾注释或未知变量。

API / Worker 启动时读取同一文件；修改后需重启两者。已设置的进程环境变量优先于文件（包括启动脚本的 `-AllowedCidrs`）。`HONEYAGENT_ENV_FILE` 可在进程环境中指定其他文件，设为空字符串可禁用本地文件读取。自动集成测试显式禁用，避免使用用户密钥和授权范围。

只有任务选择硅基流动分析并明确允许发送观测后才启用后台模型。桌面聊天配置与此独立，可在客户端设置中导入 `.env` 的模型配置。

需要单独验证模型连接时运行：

```powershell
.venv/Scripts/python.exe scripts/check-model.py
```

这是显式手工检查，会向硅基流动发送文档保留地址的合成记录，不包含内网资产。按实际账号的额度和计费规则调用；只输出进度字符数、完成状态、耗时和引用校验结果，不输出密钥或模型正文。摘要保存在被忽略的 `.local/model-check.json`；失败返回非零退出码。普通测试不调用外部模型。

## 分批观测与独立分析

新增 ARP/FDB 批次和资产 MAC 来源；`POST /api/v1/runs/{id}/observations/preview` 使用与保存相同的校验，只返回合并预览，不持久化。客户端确认后才调用原保存接口，保存时再次检查当前状态。所有证据共用 ID 去重与数量上限；ARP IP 不能越过运行范围。旧批次仍可幂等重试。推导与半自动填写说明见 Doc 的 `milestones/connection-evidence.md`。

客户端可向 `/api/v1/runs/{id}/observations` 提交观测批次。服务端先校验并事务保存观测和事件，Worker 随后执行本地规则分析；分析异常不会撤销观测。`GET /api/v1/runs/{id}` 返回 `topology.raw` 和 `topology.batches`，现有事件流通知客户端刷新。

失败批次通过 `/api/v1/runs/{id}/observations/{batchId}/retry` 单独重试，需 requestId 和 expectedVersion。幂等重试不重复采集；分析最多三次尝试，认领超过 30 秒按中断处理。旧结果不能覆盖后续重试结果。

观测入口仅接受任务范围内的 IPv4 资产，以及带唯一证据 ID 的邻居/通信记录；不授予主机管理权限。`examples/observations` 是默认客户端样例范围的三批合成观测，可从客户端依次导入。本节说明手动导入入口；真实 TCP 采集与可选模型分析见上方 0.7.0 说明。升级后请重启 API 与 Worker。

HoneyAgent 0.7.0 的 C/S 开发服务端。FastAPI + SQLAlchemy，独立 Worker 推进演示计划、受限 TCP 采集与批次分析。关闭客户端或 API 不会取消数据库中的运行；Worker 保持在线时继续执行。

## 本机启动

需要 Python 3.12，在本仓库执行一次：

```powershell
py -3.12 -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.lock
```

打开两个终端，分别执行：

```powershell
# 终端一：API，绑定 127.0.0.1:8000
./scripts/start-api.ps1
# 终端二：独立 Worker
./scripts/start-worker.ps1
```

首次启动 API 会生成 `.local/dev-token.txt`。把文件内容填入客户端的“服务端任务 → 访问令牌”。该令牌只是本机开发认证，不具备用户身份和角色权限；不能作为公网生产认证。不要在聊天或 Git 中分享令牌。

默认数据库为本仓库 `.local/control-plane.db`。`DATABASE_URL` 可设置 SQLAlchemy URL；API 与 Worker 必须使用同一数据库。SQLite 已通过本机验证，PostgreSQL 适配依赖已安装但本批未做实例联调。

## 已实现

- 会话下的多个独立运行，运行 ID 与会话 ID 分离。
- 服务端持久状态、独立 Worker、每步反馈、按事件序号恢复 SSE。
- 暂停、继续、取消，尚未执行步骤的人工接管、结果复用、带原因跳过。
- 命令 requestId 去重、内容指纹与乐观版本锁；运行状态、事件、操作回执原子提交。
- Worker 心跳与中断恢复；停机期间不算已执行时间。多个演示 Worker 不重复推进同一时间段。

提交计划只接收 draft。相同计划 ID、相同内容重试返回已有运行；相同 ID、不同内容返回 409。操作命令需要 expectedVersion 和 requestId。发生超时可使用原 requestId 与原请求体重试，不能换 ID 盲目重复操作。

人工结果必须覆盖任务范围，时间在 24 小时内并包含必要结构字段。通过校验不代表来源真实；状态分别记录为 reported / reused / skipped，不混同为工具检查通过。

## 边界

本版包含演示执行器及范围受限的 TCP 采集器；尚无 SSH 部署、漏洞检测或大模型自主执行工具。SQLite 单库开发模式不等于生产任务系统；OIDC/RBAC、Alembic 迁移、事务 Outbox/队列、Agent mTLS 与工具幂等还需要后续实施。目前开发 schema 使用 create_all 初始化，不支持静默升级旧生产数据库。

API 按任务 ID 可访问所有本机开发运行；只有单一开发令牌，尚无多租户隔离。禁止直接公网部署。Worker 的数据库 CAS 只保护本版无外部副作用的演示执行，不能替代未来真实工具执行的租约与去重协议。

## 验证与接口

```powershell
.venv/Scripts/python.exe -m pytest -q
.venv/Scripts/python.exe export_contracts.py
```

OpenAPI 在 `contracts/openapi.json`。服务启动后 `/docs` 可查看接口；运行命令和事件接口需要 Bearer token。桌面端联调测试位于 Client 的 `tests/server-run-desktop.cjs`，使用临时数据库和独立进程，运行前需确保 8000 端口空闲。
