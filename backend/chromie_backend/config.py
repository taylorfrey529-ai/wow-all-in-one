from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from .errors import ChromieError
from .util import read_json, require_relative_under

DEFAULT_ROOT = Path("/mnt/data/workspace/wow-private-server")

@dataclass(frozen=True)
class Config:
    root: Path
    raw: dict[str, Any]

    @classmethod
    def load(cls, root: Path | str = DEFAULT_ROOT) -> "Config":
        root_path = Path(root).resolve()
        if not root_path.is_dir():
            raise ChromieError("CANONICAL_ROOT_MISSING", "canonical workbench root does not exist", {"root": str(root_path)})
        config_path = root_path / "config" / "chromie.json"
        raw = read_json(config_path)
        if raw.get("schema_version") != 2:
            raise ChromieError("CONFIG_SCHEMA_MISMATCH", "Chromie# v2 requires schema_version=2", {"path": str(config_path), "value": raw.get("schema_version")})
        configured_root = Path(raw.get("canonical_root", "")).resolve()
        if configured_root != root_path:
            raise ChromieError("CANONICAL_ROOT_MISMATCH", "configured canonical_root does not match the active workbench", {"configured": str(configured_root), "active": str(root_path)})
        api = raw.get("api", {})
        if api.get("host") != "127.0.0.1" or int(api.get("port", 0)) != 5290:
            raise ChromieError("API_BIND_POLICY_VIOLATION", "Chromie# v2 management API must bind exactly to 127.0.0.1:5290", {"api": api})
        return cls(root=root_path, raw=raw)

    @property
    def authority_path(self) -> Path:
        return require_relative_under(self.root, str(self.raw.get("authority_manifest", "config/authority.json")), "authority_manifest")
    @property
    def state_file(self) -> Path:
        return require_relative_under(self.root, str(self.raw.get("state_file", "state/chromie-state.json")), "state_file")
    @property
    def logs_dir(self) -> Path:
        return require_relative_under(self.root, str(self.raw.get("logs_dir", "logs")), "logs_dir")
    @property
    def ports(self) -> dict[str, int]:
        return {k: int(v) for k, v in self.raw["ports"].items()}
    @property
    def readiness_timeout(self) -> float:
        return float(self.raw.get("readiness_timeout_seconds", 60))
    @property
    def client_window_timeout(self) -> float:
        return float(self.raw.get("client_window_timeout_seconds", 20))
