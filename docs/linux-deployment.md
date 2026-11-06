# Linux 采集端部署与 Windows 联调

控制中心和采集 Agent 可以在不同机器上运行。中心负责模型与任务管理，采集端负责目标网络中的实际检查。

## Linux 采集端

1. 在控制中心登记 Agent 身份、站点和网络区域。将专属配置保存到 `/opt/tracegrid-agent/.local/worker.json`；扫描网段由部署主机的实际网卡和路由上报，无需预配置 CIDR 列表。
2. 在目标机部署 Agent 代码和对应平台工具，不复制 Windows 虚拟环境。
3. 创建运行环境并启动：

```bash
cd /opt/tracegrid-agent
python3 -m venv .venv
.venv/bin/python -m tracegrid.worker
```

持续运行使用 `deploy/tracegrid-collector.service`。创建服务账号 `tracegrid`，给予项目只读权限与 `.local/` 写权限；私有目录建议 700、配置建议 600。默认普通账号运行，高权限检查由管理员按工具需要单独授权；不能读取的配置保持 unknown，不自动提权。

采集端主动连接中心 HTTPS，正常模式不监听远程控制端口、不需要模型 API Key。网络发现按 Agent 所在位置的可达性执行。Windows 同样使用 `python -m tracegrid.worker`，但需要为 Windows 构建工具，某些原始报文检查还需要相应驱动及权限。

## 中心与客户端

中心部署、HTTPS 反向代理、私有配置生成和多采集点启动见 [Server README](../../AgentPlatformServer/README.md)。客户端连接中心，不再给每个采集点建立 SSH 转发。

```powershell
$env:TRACEGRID_SERVER_PROFILE = 'C:\private\tracegrid-client.json'
npm run desktop
```

多个站点可以使用相同私网地址。必须为隔离的地址空间设置不同 siteId/networkId，汇总后才不会错误合并资产。同一 Agent 身份只运行一个采集进程；同一主机需运行多个实例时使用不同身份与独立的配置、数据目录。

## 恢复与兼容

`.local/worker-data/` 保存原始采集记录和游标，`.local/worker-data-dispatch/` 保存待确认派发。断网保留，恢复重传。中心不会把失联任务自动迁移到其他采集点，避免重复扫描；取消会保存当前原子操作返回的证据。

旧 `.local/data/` 不删除，由中心迁移脚本只读导入。原单机模式仅在显式运行 `python -m tracegrid --standalone` 时启用；旧单机文档中的 HTTP/SSH 连接方式不属于新架构默认部署。

## 验证

```bash
.venv/bin/python -m unittest discover -s tests -v
```

多地点回归在 Server 项目使用两个合成采集点验证。Windows 联调不等于已完成 Linux 生产环境验收。
