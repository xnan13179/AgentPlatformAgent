"""Deterministic exposure observations. An open port is not a verified vulnerability."""
PORT_RULES = {
    21: ("FTP 端口可达", "检查匿名访问与明文传输配置"),
    23: ("Telnet 端口可达", "确认使用必要性，优先采用加密管理协议"),
    445: ("SMB 端口可达", "检查共享权限、补丁及网络访问边界"),
    3389: ("远程桌面端口可达", "核对管理访问范围与身份认证策略"),
    6379: ("Redis 常用端口可达", "核对服务身份、认证和绑定地址"),
    3306: ("数据库常用端口可达", "核对服务身份和数据库访问范围"),
}


def assess(node, evidence, mode="tcp"):
    findings = []
    for port in node.get("openPorts", []):
        if port not in PORT_RULES:
            continue
        title, recommendation = PORT_RULES[port]
        findings.append({"id": f"exposure-{node['id']}-{port}", "title": title,
                         "severity": "medium", "kind": "exposure", "category": "端口暴露",
                         "description": f"观察到 TCP/{port} 连接成功；未识别服务版本、认证配置或验证漏洞。",
                         "recommendation": recommendation, "evidence": evidence,
                         "status": "待复核", "verified": False})
    return {"nodeId": node["id"], "asset": node["name"], "ip": node["ip"],
            "severity": "medium" if findings else "unknown", "services": node["services"],
            "summary": ("仅完成本机信息采集，未执行端口检查，不作风险评级。" if mode == "local" else
                        f"记录 {len(findings)} 项暴露面复核建议。未执行补丁、账号、配置基线或漏洞验证。"),
            "coverage": "inventory" if mode == "local" else "tcp-exposure",
            "findings": findings, "source": "真实采集记录 · 确定性暴露面规则"}
