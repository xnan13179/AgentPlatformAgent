import platform
from .registry import SkillRegistry


def host_health(extended=False):
    return SkillRegistry().execute(platform.system(), extended)
