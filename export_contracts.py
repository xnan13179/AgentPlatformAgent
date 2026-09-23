import json
from pathlib import Path
from honeyagent.app import create_app

app = create_app("sqlite:///:memory:", "contract-generation-not-a-live-secret")
Path("contracts").mkdir(exist_ok=True)
Path("contracts/openapi.json").write_text(json.dumps(app.openapi(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
app.state.store.close()
