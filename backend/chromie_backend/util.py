from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Iterable

from .errors import ChromieError

def sha256_file(path: Path, chunk_size: int = 4 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while block := fh.read(chunk_size):
            h.update(block)
    return h.hexdigest()

def atomic_write_json(path: Path, payload: dict[str, Any], mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    finally:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass

def read_json(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ChromieError("FILE_MISSING", f"required file is missing: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ChromieError("JSON_INVALID", f"invalid JSON: {path}", {"line": exc.lineno, "column": exc.colno}) from exc

def run_checked(argv: list[str], *, env: dict[str, str] | None = None, cwd: Path | None = None, timeout: float = 10.0) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(argv, cwd=str(cwd) if cwd else None, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False)
    except FileNotFoundError as exc:
        raise ChromieError("COMMAND_MISSING", f"command not found: {argv[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ChromieError("COMMAND_TIMEOUT", f"command timed out: {argv[0]}", {"argv": argv[:2], "timeout_seconds": timeout}) from exc

def tcp_ready(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False

def wait_for_ports(ports: Iterable[int], *, host: str = "127.0.0.1", timeout: float = 60.0) -> None:
    wanted = list(ports)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if all(tcp_ready(host, port) for port in wanted):
            return
        time.sleep(0.25)
    raise ChromieError("REALM_NOT_READY", "one or more local realm ports did not become ready", {"host": host, "ports": wanted, "missing": [p for p in wanted if not tcp_ready(host, p)]})

def path_is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False

def require_relative_under(root: Path, value: str, label: str) -> Path:
    p = Path(value)
    resolved = p.resolve() if p.is_absolute() else (root / p).resolve()
    if not path_is_within(resolved, root):
        raise ChromieError("PATH_ESCAPES_WORKBENCH", f"{label} escapes the canonical workbench", {"value": value, "root": str(root)})
    return resolved
