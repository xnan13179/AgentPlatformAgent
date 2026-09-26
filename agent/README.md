# HoneyAgent Windows Agent 0.1.0

独立 Go 可执行程序，当前仅提供 `windows-inventory-v1` 只读能力。它主动连接服务端，无需 Python、Node 或桌面 UI，不监听远程控制端口。源代码暂放共享 Server 仓库，协议和程序都不依赖 React。

## 构建与接入

使用 Go 1.27.1，Server 根目录执行 `scripts/build-agent.ps1`，输出 `.local/agent-release/honeyagent-agent.exe`。工具链与二进制不提交 Git。将此 EXE 复制到目标 Windows 机器。

1. 服务端设置授权保存白名单 `HONEYAGENT_ALLOWED_CIDRS`，启动 API 与 Worker。
2. 客户端连接“服务端任务”，展开“执行节点 → 接入新机器”，填写名称及允许保存的 IP，创建身份。
3. 在目标机器 PowerShell 运行界面生成的 `enroll --server ... --id ...` 命令；交互式粘贴接入码，不把凭据放命令行。接入码 15 分钟内有效，首次成功绑定身份后不能更换机器凭据；丢失响应可以使用同一数据目录重试 enroll。
4. 执行 `.\honeyagent-agent.exe run`。程序保持前台运行，Ctrl+C 停止；当前不安装 Windows 服务，不自动开机启动。
5. 客户端选择在线 Agent，预检采集位置/保存范围，确认下发。关闭客户端不停止 Agent。

远程地址必须 HTTPS，证书必须由 Windows 信任；程序没有跳过证书校验参数，不跟随重定向。本机联调允许 `http://127.0.0.1:8000`。不要把另一台机器的 `127.0.0.1` 当成服务端地址。可由 Uvicorn TLS 或正确配置的内网 HTTPS 代理承载；代理转发头只能信任明确的代理地址，不能将开发令牌服务直接公开到公网。

默认状态目录为 `%AppData%\HoneyAgent\Agent`。用 `--data-dir` 可以选择独立目录；enroll/run 必须使用同一目录及同一 Windows 用户。整个配置和待回传记录由当前用户的 DPAPI 加密，文件原子替换；进程锁防止两个程序同时使用同一目录。不要共享状态目录或复制已注册身份到另一台机器。二进制目前未签名。

## 能力与恢复语义

- 固定读取 IPv4 网卡、ActiveStore 路由和邻居缓存；每条命令 12 秒超时、500 行 / 256 KB 上限。没有任意 Shell、主动扫描、主机登录或蜜点部署能力。
- 服务端下发命令只有类型、步骤、范围和已保存接口上下文，不包含脚本、密码或模型密钥。Agent 再核对接入时的范围，并在本机过滤记录和多余字段后上传；服务端再次校验。
- 同一 Agent 同时只有一个只读命令，领取有效期 60 秒。在线心跳每 5 秒，30 秒未见心跳标为离线。
- 领取先落盘，结果落盘后才上传。确认响应丢失时补传同一份结果，服务端事务回执保证观测不重复保存。
- 进程重启时若只有领取记录，没有已保存结果，报告 interrupted，不自行重跑。服务端租约超时后显示失败，可人工单步重试，最多三次。
- 暂停阻止后续领取，已领取的只读命令可以完成并保存。取消/撤销身份不能立即杀掉断线机器上的进程，但服务器不再接收新结果；本地命令最多运行至超时。
- HTTP 409 为并发冲突，保留待回传结果并重试；410 为命令失效，422 为结果被拒绝，保留加密 `receipt-命令ID.bin` 后继续。最多保留 100 个此类回执，达到上限后停止推进，等待人工核查。401 停止程序并保留本机待确认结果。
- 撤销后如需重新接入，创建新身份、使用新目录注册；旧目录保留用于核对，不静默删除。

## 协议与测试

操作端 API：`GET/POST /api/v1/agents`、`POST /api/v1/agents/{id}/revoke`、`POST /api/v1/agent-inventories[/preview]`。需要现有开发访问令牌。

Agent 专用：`POST /agent-protocol/v1/agents/{id}/{register,heartbeat,poll,results}`。注册使用一次性接入码；其余使用独立 Agent 凭据，只保存哈希。Agent 凭据不能读取管理接口或其他任务。OpenAPI 是协议真源。

Server Python 测试验证身份、范围、租约、幂等和撤销。`cd agent; go test ./...` 包含实际 Python API 进程的启动/重启联调，只注入合成网络表项。先安装 Server 的 Python 依赖，`python` 应指向该环境；也可设置 `HONEYAGENT_TEST_PYTHON` 为解释器绝对路径。Windows 额外验证真实 DPAPI 和进程锁。`go vet ./...` 检查 Go 代码。固定读取脚本与 Python 适配器的一致性由测试约束。

当前是单组织开发接入：TLS + 每台 Agent 凭据，尚未实现 mTLS、正式用户/工作区授权、证书轮换、签名升级、服务安装或副作用命令对账。不能据此宣称生产 Agent 或真实蜜点部署已完成。后续写操作需要另建审批、执行日志、对账与回滚协议，不能直接复用只读租约超时语义。

工具依据：[Go 下载](https://go.dev/dl/)、[Go HTTP Client](https://pkg.go.dev/net/http#Client)。
