"""Optional external Lynis adapter; installation and elevation are never automatic."""
import os
from pathlib import Path
from .binaries import executable as resolve_binary
import subprocess
import tempfile


def parse_report(text):
    warnings, suggestions = [], []
    for line in text.splitlines():
        key, separator, value = line.partition('=')
        if separator and key in ('warning[]', 'suggestion[]'):
            (warnings if key == 'warning[]' else suggestions).append(value[:1000])
    if 'lynis_version=' not in text:
        raise ValueError('Invalid Lynis report')
    return {'warnings': warnings[:100], 'suggestions': suggestions[:100]}


def lynis_health():
    executable = resolve_binary('lynis')
    if not executable:
        return {'check': 'lynis-audit', 'available': False, 'reason': '未安装 Lynis，扩展审计未执行'}
    try:
        with tempfile.TemporaryDirectory(prefix='tracegrid-lynis-') as directory:
            report = Path(directory) / 'report.dat'
            result = subprocess.run([executable, 'audit', 'system', '--quick', '--no-colors', '--no-log',
                                     '--report-file', str(report)],
                                    capture_output=True, text=True, timeout=120,
                                    env={**os.environ, 'LC_ALL': 'C'})
            if result.returncode or not report.is_file() or report.stat().st_size > 2 * 1024 * 1024:
                raise ValueError('Audit failed')
            return {'check': 'lynis-audit', 'available': True,
                    'raw': parse_report(report.read_text(encoding='utf-8', errors='replace'))}
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {'check': 'lynis-audit', 'available': False, 'reason': 'Lynis 执行失败、权限不足、超时或报告无效'}
