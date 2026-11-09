"""One selected OS observation per invocation; capability reporting runs no audit."""
import platform
from .catalog import skill_catalog
from .inventory import local_inventory
from .windows_health import windows_health, COMMANDS as WINDOWS_HEALTH
from .windows_baseline import windows_baseline, COMMANDS as WINDOWS_BASELINE
from .linux_health import linux_health
from .linux_baseline import linux_baseline
from .system_baseline import system_baseline
from .lynis import lynis_health
from ..domain.health import judge
from ..domain.host_plan import CHECKS


class HostActions:
    def capabilities(self):
        system = platform.system()
        skill = next((item for item in skill_catalog() if item.get('platform') == system), None)
        checks = set(skill['checks'] + skill.get('optionalChecks', [])) if skill else set()
        return [{'id': name, 'available': name in checks, 'name': judge({'check': name, 'available': False})['title'],
                 'reason': '' if name in checks else '当前主机平台不适用', 'os': system} for name in sorted(CHECKS)] + [
            {'id': 'local_inventory', 'available': True, 'name': '主机与网卡信息', 'os': system},
            {'id': 'host_review', 'available': True, 'name': '主机证据与覆盖汇总', 'os': system}]

    def execute(self, tool, request):
        if tool == 'local_inventory':
            return local_inventory(request['scope'])
        if tool not in CHECKS:
            raise ValueError('未注册主机检查')
        if tool not in {item['id'] for item in self.capabilities() if item['available']}:
            return {'check': tool, 'available': False, 'reason': '当前平台不支持此检查'}
        if tool in WINDOWS_HEALTH:
            records = windows_health({tool})
        elif tool in WINDOWS_BASELINE:
            records = windows_baseline({tool})
        elif tool in ('linux-ssh', 'linux-firewall'):
            records = linux_health({tool})
        elif tool == 'disk-capacity':
            records = system_baseline()
        elif tool == 'lynis-audit':
            if not request.get('extended'):
                return {'check': tool, 'available': False, 'reason': '未启用扩展系统审计'}
            records = [lynis_health()]
        else:
            records = linux_baseline({tool})
        return next(record for record in records if record['check'] == tool)
