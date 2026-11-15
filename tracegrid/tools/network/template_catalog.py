"""Small project-owned issue catalog, shipped with the SDK sources and deployment package."""
import json
from ..binaries import ROOT

DIRECTORY = ROOT / 'tools/sdk/nuclei/templates'


def catalog():
    return json.loads((DIRECTORY / 'catalog.json').read_text(encoding='utf-8'))


def selected(ids):
    entries = {item['id']: item for item in catalog()}
    if not ids or len(ids) != len(set(ids)) or any(ident not in entries for ident in ids):
        raise ValueError('必须选择目录内的明确检测模板')
    return [entries[ident] for ident in ids]
