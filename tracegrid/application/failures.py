"""Keep actionable diagnostics without exception messages, source code or locals."""
from pathlib import Path
import traceback

ROOT = Path(__file__).resolve().parents[2]


def failure_details(run, error):
    details = {'phase': run.get('phase', ''), 'tool': (run.get('progress') or {}).get('tool', ''),
               'errorType': type(error).__name__}
    for frame in reversed(traceback.extract_tb(error.__traceback__)):
        try:
            relative = Path(frame.filename).resolve().relative_to(ROOT)
        except ValueError:
            continue
        details['source'] = {'file': relative.as_posix(), 'line': frame.lineno, 'function': frame.name}
        break
    return details
