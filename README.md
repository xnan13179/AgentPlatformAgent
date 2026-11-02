# TraceGrid Local Agent

本机联调项目：Python 标准库实现，无第三方运行依赖。API、任务编排、工具执行、模型适配与证据存储独立。当前不是远端多 Agent 平台；客户端直连本机回环服务。

## 启动

```powershell
cd D:\Desktop\Tanprojects\AgentPlatformAgent
python -m venv .venv
.venv\Scripts\python.exe scripts\bootstrap.py
.venv\Scripts\python.exe -m tracegrid
```

也可运行 `powershell -ExecutionPolicy Bypass -File scripts/start.ps1`。使用虚拟环境的绝对解释器，无须激活。支持 Python 3.10+，无需 pip 安装。

初始化密钥使用交互输入或 `OPENAI_API_KEY` 环境变量；`--import-codex-key` 只在显式指定时读取本机 Codex auth.json 的 OPENAI_API_KEY，不修改 Codex。

`.local/settings.json` 保存模型密钥、本机服务令牌和配置；`.local/client.json` 只有本机通信令牌和回环地址，供同级 AgentPlatformClient 主进程读取。两者均被 `.gitignore` 排除。不要分享 `.local/`。中转配置为 `https://api.ovooo.cfd/v1`、`gpt-6.1-sol`、`reasoning.effort=high`、`store=false`，可在私有配置中修改；Codex 插件、沙箱和 notify 设置不是模型 API 参数，不传给中转站。

## 使用

启动 Python 服务和 Electron 客户端；新任务默认选择「本机 Agent」。点击「检查连接」，选择本机采集或 TCP 检查。本机采集只读取操作系统地址，不扫描其他机器。TCP 检查需要确认范围，仅接受 RFC1918/回环 IPv4，每次最多 256 地址、32 端口，单连接超时 0.1–2 秒。

开启 AI 分析会向你配置的中转站发送该任务证据。模型可调用 `get_task_evidence`、`get_health_checks`、`get_asset_details` 三个只读工具，最多四轮；不能运行任意命令、部署蜜点或扩展扫描范围。连续对话只向模型发送最近对话和当前任务证据。无需 AI 也可采集和运行暴露面规则。

真实本机体检按 Windows 或 Linux 注册 Skill 执行，包含操作系统、防火墙、远程访问、内核/账号/文件权限、补丁读数等适用项目；Linux 可选调用已安装 Lynis。检查表、未知项、平台边界和外部工具研究见 `docs/health-architecture.md`。结果包含真实证据引用与采集时间。超时不会变成发现资产，端口开放不会变成漏洞验证；没有连接证据不补拓扑连线。首版不支持全面服务指纹、CVE 匹配、完整 CIS/STIG 覆盖、漏洞验证、蜜点部署、攻击归因。

任务分批原子写入 `.local/data/`，客户端定期读取带 revision 的快照。暂停在当前采集单元结束后停止；取消仍保留已返回证据；执行器重启后任务暂停，客户端可继续。模型故障不会覆盖采集记录；损坏存储会报错，不删除数据。

## 结构

```text
tracegrid/
  config.py                 私有配置
  domain/                   范围约束、确定性体检规则
  tools/                    操作系统信息和受限 TCP 连接
  application/              调度、暂停恢复、证据和操作投影
  storage/                  原子持久化、幂等创建和恢复
  model/                    Responses 适配、只读工具循环
  transport/                127.0.0.1 HTTP 适配
scripts/                    初始化、启动和测试
tests/                      替身采集和模型单元测试
.local/                     密钥、令牌、任务数据（忽略）
.venv/                      本项目虚拟环境（忽略）
```

接口 v1：`GET /v1/status`、`POST /v1/runs`、`GET /v1/runs/{id}`、`POST /v1/runs/{id}/commands`、`POST /v1/runs/{id}/chat`。全部要求 Bearer 本机令牌，不接受浏览器 Origin 请求，不提供 CORS。客户端通过受信任 IPC 访问，模型密钥不进入渲染进程。

## 测试

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -v
```

普通测试不读取私有模型配置，不访问模型、不探测网络。真实模型与本机联调需单独运行并说明结果；测试通过不表示目标环境漏洞已验证。

服务启动后，可显式运行 `.venv\Scripts\python.exe scripts/smoke_local.py --ai`，验证真实本机信息、连接本服务自己的回环端口，以及真实中转站分析和提问。结果写入被忽略的 `.local/live-validation.json`。不使用替身，不扫描私网。
