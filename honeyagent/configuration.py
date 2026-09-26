"""Small, literal .env reader. Never executes shell, expands variables or logs values."""
import os
from pathlib import Path

KEYS = {'SILICONFLOW_API_KEY', 'SILICONFLOW_MODEL', 'HONEYAGENT_ALLOWED_CIDRS'}
DEFAULT_FILE = Path(__file__).resolve().parent.parent / '.env'


def read_settings(path):
    path = Path(path)
    if not path.exists():
        return {}
    if path.stat().st_size > 16384:
        raise ValueError('本地 .env 超过 16 KB，请只保留配置项')
    try:
        content = path.read_text(encoding='utf-8-sig')
    except (OSError, UnicodeError):
        raise ValueError('无法读取本地 .env，请检查权限和 UTF-8 编码') from None
    result = {}
    for index, line in enumerate(content.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        key, separator, value = line.partition('=')
        key, value = key.strip(), value.strip()
        if not separator or key not in KEYS:
            raise ValueError(f'.env 第 {index} 行不是支持的配置项')
        if key in result:
            raise ValueError(f'.env 第 {index} 行重复定义配置项')
        if value[:1] in ('"', "'"):
            if len(value) < 2 or value[-1] != value[0]:
                raise ValueError(f'.env 第 {index} 行引号不完整')
            value = value[1:-1]
        elif any(c.isspace() for c in value):
            raise ValueError(f'.env 第 {index} 行不支持行尾注释或未加引号的空白')
        if any(ord(c) < 32 for c in value) or len(value) > 2000:
            raise ValueError(f'.env 第 {index} 行格式无效')
        result[key] = value
    return result


def load_local_settings(environ=None):
    environ = os.environ if environ is None else environ
    location = environ.get('HONEYAGENT_ENV_FILE', str(DEFAULT_FILE))
    if not location:  # Explicit opt-out for tests and managed deployments.
        return
    for key, value in read_settings(location).items():
        if value:
            environ.setdefault(key, value)
