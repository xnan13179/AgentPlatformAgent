"""A small explicit skill executor: manifests describe capabilities; code grants them."""
from .catalog import skill_catalog
from .windows_health import windows_health
from .windows_baseline import windows_baseline
from .linux_health import linux_health
from .linux_baseline import linux_baseline
from .system_baseline import system_baseline
from .lynis import lynis_health


class SkillRegistry:
    def __init__(self):
        self.manifests = {skill['platform']: skill for skill in skill_catalog()}
        self.executors = {
            'windows_health': lambda: windows_health() + windows_baseline() + system_baseline(),
            'linux_health': lambda extended=False: linux_health() + linux_baseline() + system_baseline(),
        }

    def execute(self, system, extended=False):
        skill = self.manifests.get(system)
        if not skill:
            return [{'check': 'host-platform', 'available': False, 'reason': '首版只支持 Windows 与 Linux'}]
        executor = self.executors[skill['tool']]
        records = executor(extended) if system == 'Linux' else executor()
        if extended and system == 'Linux':
            records[2:2] = [lynis_health()]
        allowed = set(skill['checks'] + skill.get('optionalChecks', []))
        if any(record['check'] not in allowed for record in records):
            raise ValueError('工具返回未注册的检查项目')
        return records
