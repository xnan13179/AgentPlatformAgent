"""Versioned model-facing execution contracts; implementations live outside the model layer."""


def function(name, description, properties):
    return {'type': 'function', 'name': name, 'description': description, 'strict': True,
            'parameters': {'type': 'object', 'properties': properties,
                           'required': list(properties), 'additionalProperties': False}}


ACTION_TOOLS = [
    function('list_execution_tools', '查看部署主机的命令、发现与体检工具以及实际进程权限。', {}),
    function('execute_diagnostic_command', '立即执行一个已注册的本机只读诊断命令，返回原始输出和证据引用；不会扫描远程主机。', {
        'command_id': {'type': 'string', 'enum': ['host_identity', 'network_interfaces', 'routing_table', 'listening_ports', 'firewall_status']}}),
    function('start_security_task', '按用户明确指定的目标启动后台采集和体检任务。network 自动规划多路发现、服务探测及风险复核；local 检查 Agent 本机系统基线。返回任务编号不代表执行完成。', {
        'mode': {'type': 'string', 'enum': ['network', 'local']},
        'scope': {'type': ['string', 'null'], 'description': '用户本次明确输入的内网 IPv4/CIDR；null 表示沿用当前任务范围，或用户明确要求的当前网段/本机。'},
        'requirement': {'type': 'string', 'description': '用户要完成的检查目标，交给后台规划器选择原子工具。'},
        'extended': {'type': 'boolean', 'description': '是否启用已安装的扩展只读审计工具。'}}),
]
