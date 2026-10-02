from __future__ import annotations
import time
from pathlib import Path
from typing import Any
from .util import atomic_write_json, read_json

class StateStore:
    def __init__(self, path: Path):
        self.path = path

    def read(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"schema_version": 2, "client_session": "stopped", "updated_at": None}
        try:
            return read_json(self.path)
        except Exception:
            return {"schema_version": 2, "client_session": "unknown", "updated_at": None}

    def update(self, **changes: Any) -> dict[str, Any]:
        data = self.read()
        data.update(changes)
        data["schema_version"] = 2
        data["updated_at"] = int(time.time())
        atomic_write_json(self.path, data)
        return data
