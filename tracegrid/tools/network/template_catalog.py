"""Project-owned issue catalog plus a curated, read-only CVE detection pack.

The built-in catalog is small and audited. ``templates/extra/manifest.json`` may add
official nuclei-templates entries that passed the read-only curation filter (GET/HEAD
only, no body, no redirects, no OAST). Extra templates are executed through the Nuclei
CLI fallback; rebuilding the Go SDK embeds them too.
"""
import json
from pathlib import Path

from ..binaries import ROOT

DIRECTORY = ROOT / 'tools/sdk/nuclei/templates'
EXTRA_DIRECTORY = DIRECTORY / 'extra'
MANIFEST = EXTRA_DIRECTORY / 'manifest.json'


def _extra():
    if not MANIFEST.is_file():
        return []
    try:
        items = json.loads(MANIFEST.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return []
    entries = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        ident = item.get('id')
        if not isinstance(ident, str) or not ident.startswith('CVE-'):
            continue
        if not (EXTRA_DIRECTORY / (ident + '.yaml')).is_file():
            continue
        entries.append(item)
    return entries


def catalog():
    built_in = json.loads((DIRECTORY / 'catalog.json').read_text(encoding='utf-8'))
    known = {item['id'] for item in built_in}
    return built_in + [item for item in _extra() if item['id'] not in known]


def selected(ids):
    entries = {item['id']: item for item in catalog()}
    if not ids or len(ids) != len(set(ids)) or any(ident not in entries for ident in ids):
        raise ValueError('必须选择目录内的明确检测模板')
    return [entries[ident] for ident in ids]


def template_path(entry):
    """Where the template file lives: built-ins beside catalog.json, extras in extra/."""
    ident = entry['id']
    extra = EXTRA_DIRECTORY / (ident + '.yaml')
    return extra if extra.is_file() else DIRECTORY / (ident + '.yaml')
