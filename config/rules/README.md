# 自定义只读应用暴露核查规则目录

将自定义 `.json` 规则文件放入本目录后，`app_exposure_audit` 会自动加载并与内置 34 条规则合并（仅允许只读 `GET`/`HEAD` 探测，自动进行 Soft-404 基线抑制）。

## 单条或数组 JSON 示例

```json
[
  {
    "id": "custom-metrics-exposed",
    "app": "Custom App",
    "title": "自定义内部监控端点暴露",
    "severity": "medium",
    "category": "自定义只读规则",
    "method": "GET",
    "paths": ["/internal/status", "/debug/health"],
    "bodyPatterns": ["\"service_status\"\\s*:", "internal-debug-panel"],
    "impact": "内部运行状态接口对外可见。",
    "recommendation": "将监控端点限制在受信内网访问。"
  }
]
```
