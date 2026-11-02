# 体检与风险分析实现

执行链：任务范围验证 → 原始资产采集 → 按平台选择 Skill → 白名单工具执行 → 原始证据入库 → 确定性检查判定 → AI 调用证据工具解读 → 客户端拓扑、时间轴、检查项和报告。

第一版采用小型显式 SkillRegistry，无需 LangChain/LangGraph 等依赖。模型使用 Responses function calling；工具和判定独立于模型，可替换成其他编排框架。SKILL.md/skill.json 描述流程和能力，执行权限由 Python 白名单授予，提示词不能添加任意 Shell 命令。Windows 约 19 个、Linux 约 24 个检查项取决于 OS、工具和权限；未读到的项目一律保留 unknown。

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
- [Nmap 服务版本探测](https://nmap.org/book/man-version-detection.html)：下一步可补服务指纹；本版不捆绑/自动安装 Nmap，现有 TCP 检查不冒充版本探测。
- [Cloudflare security-audit-skill](https://github.com/cloudflare/security-audit-skill)：代码审计工作流，适合审查工程，不直接当成主机体检执行器。
- [OpenSCAP](https://www.open-scap.org/) 与 [SCAP Security Guide](https://github.com/ComplianceAsCode/content)：后续 Linux CIS/STIG 基线扩展候选，依赖发行版、策略版本和 root 读取权限；本版未宣称实现完整标准。

后续可以新增平台权限合适的工具、基于资产版本的漏洞候选匹配、配置基线或 SBOM 检查。新增适配器必须区分命中候选与验证结果，保留规则版本、来源和覆盖缺口。普通测试使用替身采集，真实 Windows 联调单独运行；Linux 原生逻辑有替身测试，仍需目标 Linux 实机验收。
