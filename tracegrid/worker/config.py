"""Collector settings deliberately have no model/API-key fields."""
import json
import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class WorkerSettings:
    agent_id: str
    token: str
    server_url: str
    data_dir: Path
    interval: float = 2

    @classmethod
    def load(cls):
        path = Path(os.environ.get('TRACEGRID_WORKER_CONFIG', ROOT / '.local/worker.json'))
        raw = json.loads(path.read_text(encoding='utf-8-sig'))
        configured_data = Path(raw.get('dataDir', '.local/worker-data'))
        settings = cls(agent_id=raw['agentId'], token=raw['token'], server_url=raw['serverUrl'].rstrip('/'),
                       data_dir=configured_data if configured_data.is_absolute() else ROOT / configured_data)
        settings.validate()
        return settings

    def validate(self):
        url = urlsplit(self.server_url)
        if (url.scheme not in ('https', 'http') or not url.hostname or url.username or url.password or url.query or url.fragment
                or url.path not in ('', '/') or url.scheme == 'http' and url.hostname not in ('127.0.0.1', 'localhost', '::1')):
            raise ValueError('远程控制中心必须使用 HTTPS，本机联调可使用回环 HTTP')
        if not isinstance(self.token, str) or len(self.token) < 32 or not self.agent_id:
            raise ValueError('采集 Agent 凭据无效')
