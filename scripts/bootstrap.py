"""Create ignored local configuration without printing secrets or changing Codex."""
import argparse
import getpass
import json
import os
from pathlib import Path
import secrets

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--import-codex-key", action="store_true", help="Import only OPENAI_API_KEY from local Codex auth.json")
    args = parser.parse_args()
    local = ROOT / ".local"
    local.mkdir(exist_ok=True)
    path = local / "settings.json"
    if path.exists():
        settings = json.loads(path.read_text(encoding="utf-8"))
    else:
        key = os.environ.get("OPENAI_API_KEY", "")
        if args.import_codex_key:
            auth_path = Path(os.environ.get("CODEX_HOME", str(Path.home() / ".codex"))) / "auth.json"
            auth = json.loads(auth_path.read_text(encoding="utf-8-sig"))
            key = auth.get("OPENAI_API_KEY", "")
            if not key:
                raise SystemExit("Local Codex auth.json has no OPENAI_API_KEY; use an environment variable or interactive setup.")
        elif not key:
            key = getpass.getpass("Model API key (empty = collection only): ")
        settings = {"schemaVersion": 1, "port": 8765, "token": secrets.token_urlsafe(32),
                    "model": {"baseUrl": "https://api.ovooo.cfd/v1", "name": "gpt-6.1-sol",
                              "reasoning": "high", "apiKey": key, "store": False}}
        path.write_text(json.dumps(settings, ensure_ascii=False, indent=2), encoding="utf-8")
    # The desktop bridge reads this token-only file; it never reads the model key.
    (local / "client.json").write_text(json.dumps({"schemaVersion": 1,
        "url": f"http://127.0.0.1:{settings['port']}", "token": settings["token"]}, indent=2), encoding="utf-8")
    print("Private settings and token-only client profile are ready in .local/; no credentials printed.")


if __name__ == "__main__":
    main()
