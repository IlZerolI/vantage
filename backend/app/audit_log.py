"""Append-only audit log for every probe."""

import json
import time
from pathlib import Path


class AuditLog:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, target, check_id, result):
        entry = {"time": time.time(), "target": target, "check_id": check_id, "result": result}
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
