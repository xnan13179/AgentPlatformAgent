import copy
import json
import threading
import time
from pathlib import Path


class RunStore:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.runs = {}
        for path in self.root.glob("*.json"):
            # Fail visibly on corruption; do not overwrite or discard saved evidence.
            run = json.loads(path.read_text(encoding="utf-8"))
            if run["status"] == "running":
                run["status"] = "paused"
                run["error"] = "执行器重启，已有证据保留；请继续任务"
                run["revision"] += 1
            self.runs[run["id"]] = run
            self._write(run)

    def _write(self, run):
        path = self.root / (run["id"] + ".json")
        temporary = path.with_suffix(f".{threading.get_ident()}.tmp")
        temporary.write_text(json.dumps(run, ensure_ascii=False), encoding="utf-8")
        # Windows readers/antivirus can briefly hold the destination. Retry only sharing
        # failures, keeping the old JSON intact until replacement succeeds.
        for attempt in range(4):
            try:
                temporary.replace(path)
                break
            except PermissionError:
                if attempt == 3:
                    raise
                time.sleep(.02 * (attempt + 1))

    def get(self, run_id):
        with self.lock:
            if run_id not in self.runs:
                raise KeyError("任务不存在")
            return copy.deepcopy(self.runs[run_id])

    def create(self, run):
        with self.lock:
            for existing in self.runs.values():
                if existing["request"]["requestId"] == run["request"]["requestId"]:
                    if existing["request"] != run["request"]:
                        raise ValueError("相同 requestId 的参数发生变化")
                    return copy.deepcopy(existing), False
            self.runs[run["id"]] = copy.deepcopy(run)
            self._write(run)
            return copy.deepcopy(run), True

    def update(self, run_id, change):
        with self.lock:
            run = copy.deepcopy(self.runs[run_id])
            change(run)
            run["revision"] += 1
            self._write(run)
            self.runs[run_id] = run
            return copy.deepcopy(run)
