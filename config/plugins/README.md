# YAML 检测插件与风险模型

本目录用于放置本地 YAML 插件包。插件只做两件事：定义**只读暴露检测规则**、定义**风险分级模型**。插件不会被执行、不会被下载，也不能包含命令、脚本或凭据。

## 目录结构

```text
config/plugins/
├── README.md
└── corp-baseline/
    └── plugin.yaml
```

也支持直接放 `config/plugins/<name>.yaml`。一个插件包只使用一个 `plugin.yaml`（或顶层 yaml 文件）。

## 示例

```yaml
id: corp-baseline
name: 企业内网基线
version: 1.0.0
enabled: true

rules:
  - id: custom-metrics-exposed
    app: Custom App
    title: 自定义内部监控端点暴露
    severity: medium
    category: 自定义只读规则
    method: GET
    paths:
      - /internal/status
      - /debug/health
    bodyPatterns:
      - '"service_status"\s*:'
      - internal-debug-panel
    impact: 内部运行状态接口对外可见。
    recommendation: 将监控端点限制在受信内网访问。

riskProfile:
  id: corp-risk
  name: 企业风险分级
  version: 1.0.0
  severityOverrides:
    - match:
        category: 自定义只读规则
      severity: high
    - match:
        issueKey: tls-weak-protocols
      severity: high
  priority:
    critical: 4
    high: 3
    medium: 2
    low: 1
```

## 校验与安全边界

- 只接受 `GET` / `HEAD`，路径必须是站内路径（以 `/` 开头），不跟随重定向。
- `bodyPatterns` 必须是合法正则，最长 200 字符，每个规则最多 6 条。
- 单文件不超过 64 KiB；单个插件最多 200 条规则；规则 ID 全局唯一。
- 插件 ID、规则 ID 只允许小写字母、数字、`.`、`_`、`-`。
- 只启用一个 `riskProfile`；启用多个时，风险覆盖整体失效而不是猜测使用哪一个。
- 校验失败会整包跳过，并在采集端能力的 `pluginErrors` 中返回原因；不会加载一半。
- 风险模型只改派生的问题级别，原始证据不变，原级别保留在 `originalSeverity`，并记录 `riskModel` 来源。
- 插件不改变授权范围、端口、超时，也不改变“端口可达不等于漏洞”的口径。

## 生效方式

采集端每次任务重新读取本目录，不需要重启。刷新客户端「能力与规则库 → 插件」即可看到已安装插件、版本、规则数量和校验错误。
