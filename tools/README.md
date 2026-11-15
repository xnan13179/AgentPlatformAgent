# 项目工具子系统

这是 Agent 自己维护的执行层，既可使用开源 SDK，也可直接实现协议。安装独立扫描器不是必要条件。

```text
tools/
  manifest.json           上游工具版本、源码位置、Nmap 校验和
  sdk/common/             JSON 请求约束；二次检查网段与端口
  sdk/naabu/              调用 Naabu Go 库；固定 TCP Connect、30 次/秒
  sdk/nuclei/             调用 Nuclei Go 库；嵌入项目 HEAD 规则与固定路径的问题检测模板
  bin/                    迁移包中的当前平台工具（Git 忽略）
  share/                  指纹数据、依赖与许可证（Git 忽略）
.local/
  build/                  Go 源码模块、工具链与编译缓存
  sources/                Nmap / ZMap / Lynis 上游源码
  tools/bin/              本机编译的项目 SDK 与工具
  tools/linux-amd64/      交叉编译的 Linux 工具
```

模型无法传入命令、可执行文件路径、任意模板、模板 URL 或额外目标。Python 规划器选择原子操作，SDK 只收到版本化的 JSON 请求，执行结果重新进入任务证据。每个 SDK 在独立进程中运行，异常/超时不破坏 Agent 和既有任务。

## 源码构建

先准备 Python 3.10+、Go。SDK 锁定在各自 `go.mod` / `go.sum`，Go 自动下载所需编译器；构建缓存留在本项目。无须将工具安装到系统目录。

```powershell
.venv\Scripts\python.exe scripts\build_tools.py
.venv\Scripts\python.exe scripts\build_tools.py --target linux/amd64
.venv\Scripts\python.exe scripts\check_tools.py
```

网络无法连接 Go 默认模块代理时，可在当前终端指定 `GOPROXY=https://goproxy.cn,https://proxy.golang.org,direct`。`GOSUMDB` 校验保持启用。默认构建项目 SDK；`--cli` 另行构建上游 CLI，运行时优先 SDK。

Linux 本机构建使用 `python3 scripts/build_tools.py`。Nmap、ZMap、Lynis 采用独立源码构建：

```bash
# Debian/Ubuntu 示例：这些是编译所需系统库，不是扫描器安装包
sudo apt-get install build-essential cmake pkg-config git libpcap-dev libgmp-dev libjson-c-dev libunistring-dev libssl-dev
python3 scripts/build_tools_linux.py
```

Windows Nmap 源码构建使用 `python scripts/build_nmap_windows.py`，需要 Visual Studio 2022 的 C++ 工具链。脚本从官方校验过的源码和固定 SVN 修订的辅助 SDK 构建，将产物复制进项目，无 installer。当前策略使用非特权 TCP；SYN/ARP/抓包等额外模式仍取决于操作系统驱动或权限。

ZMap 与 Lynis 是 Linux 工具；Windows 通过 SDK TCP、ICMP、协议探测和 Windows 主机基线提供能力，不能把 Linux 工具伪装成跨平台库。

## 打包迁移

```powershell
.venv\Scripts\python.exe scripts\package_agent.py --target windows/amd64
.venv\Scripts\python.exe scripts\package_agent.py --target linux/amd64
```

输出 `bundle/tracegrid-<平台>-<架构>/`，包含 Agent、Skill、工具 SDK/源码、该平台产物、数据文件、构建记录与许可证。Linux 还输出保留执行权限的 `.tar.gz`，适合从 Windows 转移。迁移后执行 `python scripts/setup.py` 创建虚拟环境；在中心登记身份，将生成的配置放到采集端 `.local/worker.json`，再运行 `python -m tracegrid.worker`。采集模式不使用旧单机初始化脚本或模型密钥。

Windows 与 Linux 产物分别构建；交叉编译并不证明已在目标 Linux 环境完成运行测试。迁移包不复制 `.local/settings.json`、通信令牌、任务证据、用户数据、源码缓存或 `.venv`。普通 Git 仅保存源码、锁定依赖、规则、脚本和文档。

## 上游资料与分发

- [Naabu 源码与库](https://github.com/projectdiscovery/naabu)：MIT；资源/端口发现，本项目选 TCP Connect。
- [Nuclei SDK](https://github.com/projectdiscovery/nuclei/tree/dev/lib)：MIT；本项目执行明确选定的内嵌规则（HEAD、Git 元数据、目录索引、Spring 环境信息、PHP 诊断页），未接全量 CVE 模板；模板目录与版本清单在 `sdk/nuclei/templates/`。
- [Nmap 构建说明](https://nmap.org/book/inst-windows.html)：Nmap Public Source License，指纹数据库也是运行依赖。向项目外分发前按上游条款处理。
- [ZMap](https://github.com/zmap/zmap)：Apache-2.0；限速 SYN 资产发现，需要 Linux 原始报文权限。
- [Lynis](https://github.com/CISOfy/lynis)：GPL-3.0；只审计运行 Agent 的 Linux 主机，不能代替远端主机凭证体检。

构建脚本保留工具与 Go 模块的许可证。工具彼此独立，不把扫描器源码复制进 Python 编排文件。新增适配器应同时注册能力、计划依赖、结果投影和合成测试。
