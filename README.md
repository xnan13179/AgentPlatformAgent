# AgentPlatformServer

HoneyAgent 0.6.0 的 C/S 开发服务端。FastAPI + SQLAlchemy，独立 Worker 推进演示计划。关闭客户端或 API 不会取消数据库中的运行；Worker 保持在线时继续执行。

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

本版使用确定性的演示执行器，没有真实扫描、SSH 部署或大模型自动执行工具。SQLite 单库开发模式不等于生产任务系统；OIDC/RBAC、Alembic 迁移、事务 Outbox/队列、Agent mTLS 与工具幂等还需要后续实施。目前开发 schema 使用 create_all 初始化，不支持静默升级旧生产数据库。

API 按任务 ID 可访问所有本机开发运行；只有单一开发令牌，尚无多租户隔离。禁止直接公网部署。Worker 的数据库 CAS 只保护本版无外部副作用的演示执行，不能替代未来真实工具执行的租约与去重协议。

## 验证与接口

```powershell
.venv/Scripts/python.exe -m pytest -q
.venv/Scripts/python.exe export_contracts.py
```

OpenAPI 在 `contracts/openapi.json`。服务启动后 `/docs` 可查看接口；运行命令和事件接口需要 Bearer token。桌面端联调测试位于 Client 的 `tests/server-run-desktop.cjs`，使用临时数据库和独立进程，运行前需确保 8000 端口空闲。
