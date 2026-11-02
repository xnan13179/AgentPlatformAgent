"""Private runtime configuration; credentials never enter task records."""
import json
import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Settings:
    token: str
    api_key: str = ""
    base_url: str = "https://api.ovooo.cfd/v1"
    model: str = "gpt-6.1-sol"
    reasoning: str = "high"
    port: int = 8765
    data_dir: Path = ROOT / ".local" / "data"

    @classmethod
    def load(cls):
        path = Path(os.environ.get("TRACEGRID_CONFIG", str(ROOT / ".local" / "settings.json")))
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
        model = raw.get("model", {})
        settings = cls(token=raw["token"], api_key=os.environ.get("OPENAI_API_KEY", model.get("apiKey", "")),
                       base_url=model.get("baseUrl", cls.base_url).rstrip("/"),
                       model=model.get("name", cls.model), reasoning=model.get("reasoning", "high"),
                       port=int(raw.get("port", 8765)))
        url = urlparse(settings.base_url)
        if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
            raise ValueError("模型中转地址必须为不包含凭据、查询参数的 HTTPS 地址")
        if len(settings.token) < 32 or not 1024 <= settings.port <= 65535:
            raise ValueError("本机服务令牌或端口无效，请运行初始化脚本")
        return settings
