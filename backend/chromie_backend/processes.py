from __future__ import annotations
import os
import signal
import subprocess
import time
from pathlib import Path
from typing import Any
from .errors import ChromieError

def iter_processes() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    proc = Path("/proc")
    if not proc.is_dir():
        return rows
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "cmdline").read_bytes()
            argv = [part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part]
            rows.append({"pid": int(entry.name), "comm": (entry / "comm").read_text(errors="replace").strip(), "argv": argv})
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
    return rows

def matching_processes(name: str) -> list[dict[str, Any]]:
    wanted = name.lower()
    out = []
    for row in iter_processes():
        comm = row["comm"].lower()
        argv0 = Path(row["argv"][0]).name.lower() if row["argv"] else ""
        if comm == wanted or argv0 == wanted:
            out.append(row)
    return out

def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False

def start_logged(argv: list[str], *, cwd: Path, env: dict[str, str], log_path: Path, stdin: Any = subprocess.DEVNULL) -> subprocess.Popen[bytes]:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log = log_path.open("ab", buffering=0)
    try:
        return subprocess.Popen(argv, cwd=str(cwd), env=env, stdin=stdin, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    except Exception:
        log.close()
        raise

def stop_pid(pid: int, timeout: float = 15.0) -> None:
    if not pid_alive(pid):
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not pid_alive(pid):
            return
        time.sleep(0.2)
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if not pid_alive(pid):
            return
        time.sleep(0.1)
    raise ChromieError("PROCESS_WOULD_NOT_STOP", "process did not stop", {"pid": pid})
