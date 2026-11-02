# Linux 部署与 Windows 本机联调

Python 3.10+，运行代码无第三方 Python 依赖。Windows 使用 `.venv/Scripts/python.exe`，Linux 使用 `.venv/bin/python`，虚拟环境不可跨操作系统复制。

## Linux 前台启动

把源码复制到目标 Linux，排除 `.venv/`、`.local/` 和 `__pycache__/`，在目标机重新初始化：

```bash
cd /opt/tracegrid-agent
python3 -m venv .venv
.venv/bin/python scripts/bootstrap.py
.venv/bin/python -m tracegrid
```

初始化交互输入中转站密钥；不要在命令行参数、Git 或公开配置中放密钥。已配置固定的 Responses 地址、模型、high 推理和 store=false。后续改 `.local/settings.json` 需重启。把 `.local/` 权限限制给执行用户，例如 `chmod 700 .local`、`chmod 600 .local/*.json`。

若安装环境没有 venv 模块，按发行版提供 python3-venv。扩展审计可由管理员使用发行版包管理器安装 Lynis；程序不会自动安装工具或调用 sudo。

## 持续运行

`deploy/tracegrid-agent.service` 是 systemd 模板，默认程序在 `/opt/tracegrid-agent`，账号 `tracegrid`。先创建该服务账号、把 `.local/` 所有权交给它，再由管理员安装模板并启用服务。模板以普通用户运行并限制写入目录；nft、sshd 等因权限不可读会报告 unknown。需要更高检查覆盖时，应由管理员按实际环境单独配置权限，不静默提权。

## Windows 客户端连接 Linux

默认监听 `127.0.0.1:8765`，不直接暴露公网。Windows 可使用 SSH 转发：

```powershell
ssh -N -L 8765:127.0.0.1:8765 your-user@your-linux-host
```

将 Linux 的 `.local/client.json` 通过受控方式保存到 Windows 私有目录（只含服务令牌，没有模型密钥），然后在启动 Electron 的终端设置：

```powershell
$env:TRACEGRID_AGENT_PROFILE = 'C:\private\tracegrid-client.json'
npm run desktop
```

不要用 Windows 本机生成的服务令牌连接 Linux；两端需使用同一个 client.json。远端检查执行在 Linux 主机上，输入范围从该主机的网络可达性解释。普通网页没有 Electron IPC，需要后续独立的鉴权代理适配。

## 验证

```bash
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python scripts/smoke_local.py
```

添加 `--ai` 会使用实际中转站并消耗额度。Lynis 只在创建 local 任务时显式启用 extended 后执行；未安装或权限不足仍保留原生检查结果。Linux 部署文件已准备，不能把 Windows 联调成功当成 Linux 生产验收。
