from __future__ import annotations
from dataclasses import dataclass
from typing import Any

@dataclass
class ChromieError(RuntimeError):
    code: str
    message: str
    evidence: dict[str, Any] | None = None
    http_status: int = 409

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "evidence": self.evidence or {}}
