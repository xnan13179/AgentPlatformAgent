import json
from pathlib import Path


def skill_catalog():
    root = Path(__file__).resolve().parents[2] / 'skills'
    skills = []
    for name, tool in [('windows-health', 'windows_health'), ('linux-health', 'linux_health'), ('network-assessment', 'network_workflow')]:
        skill = json.loads((root / name / 'skill.json').read_text(encoding='utf-8'))
        if skill.get('tool') != tool or skill.get('readOnly') is not True:
            raise ValueError('体检工具清单无效')
        skills.append(skill)
    return skills
