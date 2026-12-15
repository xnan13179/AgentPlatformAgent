# 体检与风险分析实现

执行链：AI 拆解需求 → 根据实际平台/能力规划原子检查 → AI 选择下一项 → 独立工具执行 → 原始证据入库 → 规则判定和 AI 下一步决策 → AI 证据解读 → 客户端拓扑、时间轴、检查项和报告。主机模式不再一次性执行所有检查，`tools/host_actions.py` 一次只运行模型选中的控制项。

采用显式工具注册与模型 function calling，无需额外编排框架。工具、规则判定和模型通信分别维护。Skill 描述平台能力；模型从实际上报的 hostTools 中选择，Python 执行器验证名称并执行固定操作。检查数量取决于 OS、模型选项、工具和权限；未读到的项目保留 unknown，未选择项目不计为通过。模型失败会暂停，中心恢复后继续。

## 已实现的检查

- Windows：12 项，包括防火墙、Defender、UAC、RDP/NLA、SMBv1、来宾账号、账号口令要求、最近补丁记录时效、更新服务、系统卷加密、PowerShell 日志和系统盘容量。
- Linux：16 项，包括 SSH 有效配置、nftables 入站链策略、ASLR、ptrace、内核指针/日志限制、SYN Cookies、重定向、IP 转发、四类关键文件权限、UID 0 账号、敏感常用端口监听和磁盘容量。
- Linux 可选 Lynis：通过外部已安装程序扩展系统审计；保留警告/建议与失败原因。不会自动安装或提高权限。

算法输出 `pass / review / unknown`：通过只表示特定观测条件满足；review 表示需结合业务复核；unknown 不计为通过。每项包含证据引用、实际读数、理由、建议。不虚构 CVE、不计算会掩盖覆盖缺口的“安全总分”。磁盘 10% 和补丁记录 90 天是本地策略阈值，不是通用漏洞标准。

端口号不直接识别服务；版本也不能直接证明漏洞。补丁最近记录不代表补丁完整，Defender 关闭不证明没有其他防护产品，nft 默认 accept 不证明无拒绝规则，IP 转发可能是正常路由/容器需求。没有原始数据的检查保留未知状态。

## 研究与选型

- [Microsoft Get-NetFirewallProfile](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallprofile)：原生防火墙配置读取，已接入。
- [Microsoft Get-MpComputerStatus](https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus)：Defender 观测，已接入。
- [Lynis](https://cisofy.com/lynis/)：Linux/macOS/Unix 系统审计；已实现可选外部适配器，没有复制 GPL 实现，也没有在 Windows 上假装运行。
- [Nmap 服务版本探测](https://nmap.org/book/man-version-detection.html)：已接入已观测开放端口的服务与版本识别，以及固定 NSE 协议、配置和 MS17-010 检测；Nmap 可从锁定源码构建到项目中，缺失时跳过。详细脚本与覆盖边界见 [深入体检](https://github.com/xnan13179/AgentPlatformServer/blob/featureLou/docs/deep-inspection.md)。
- [Cloudflare security-audit-skill](https://github.com/cloudflare/security-audit-skill)：代码审计工作流，适合审查工程，不直接当成主机体检执行器。
- [OpenSCAP](https://www.open-scap.org/) 与 [SCAP Security Guide](https://github.com/ComplianceAsCode/content)：后续 Linux CIS/STIG 基线扩展候选，依赖发行版、策略版本和 root 读取权限；本版未宣称实现完整标准。

后续可以新增平台权限合适的工具、基于资产版本的漏洞候选匹配、配置基线或 SBOM 检查。新增适配器必须区分命中候选与验证结果，保留规则版本、来源和覆盖缺口。普通测试使用替身采集，真实 Windows 联调单独运行；Linux 原生逻辑有替身测试，仍需目标 Linux 实机验收。
