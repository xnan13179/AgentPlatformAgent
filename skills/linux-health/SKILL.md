# Linux 主机体检

默认执行只读 `sshd -T` 和 `nft --json list ruleset`。缺少权限或工具时标记 unknown，执行器不调用 sudo、不安装包、不修改配置。

SSH 仅评估系统返回的 PermitRootLogin 与 PasswordAuthentication，不审计所有 Match 条件或宣称已验证登录安全。nftables 只记录 input 基链默认策略；accept 可能配合显式拒绝规则，需人工复核，不能直接报告漏洞。无 nft 观测不表示没有其他防火墙。

扩展体检需显式开启，调用已安装的 Lynis（GPL 工具以外部进程运行，不复制其实现）。临时日志和报告在私有临时目录产生，解析后保留结构化警告/建议，清理临时副本；不修改主机配置。未安装、权限不足、超时和不可解析都记为 unknown，现有原生检查继续保留。
