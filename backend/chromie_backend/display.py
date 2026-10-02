from __future__ import annotations
import os
import re
from dataclasses import dataclass
from pathlib import Path
from .authority import Authority
from .errors import ChromieError
from .util import run_checked

DISPLAY_RE = re.compile(r"^(?:[^:]+)?:(\d+)(?:\.\d+)?$")

@dataclass(frozen=True)
class DisplaySession:
    display: str
    xauthority: Path
    source: str
    cookie_protocol: str = "MIT-MAGIC-COOKIE-1"
    def env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["DISPLAY"] = self.display
        env["XAUTHORITY"] = str(self.xauthority)
        return env

class DisplayService:
    def __init__(self, authority: Authority):
        self.authority = authority

    @staticmethod
    def _display_number(display: str) -> int:
        m = DISPLAY_RE.match(display)
        return int(m.group(1)) if m else 10000

    @staticmethod
    def _normalize_display(value: str) -> str | None:
        m = DISPLAY_RE.match(value.strip())
        return f":{int(m.group(1))}" if m else None

    def _proc_pairs(self) -> list[tuple[str, Path, str]]:
        rows = []
        proc = Path("/proc")
        if not proc.is_dir():
            return rows
        for entry in proc.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                raw = (entry / "environ").read_bytes()
            except (FileNotFoundError, PermissionError, ProcessLookupError):
                continue
            env = {}
            for part in raw.split(b"\0"):
                if b"=" in part:
                    k, v = part.split(b"=", 1)
                    env[k.decode(errors="ignore")] = v.decode(errors="ignore")
            display = self._normalize_display(env.get("DISPLAY", ""))
            xauth = env.get("XAUTHORITY")
            if display and xauth:
                rows.append((display, Path(xauth), f"proc:{entry.name}"))
        return rows

    def _candidates(self) -> list[tuple[str, Path, str]]:
        data = self.authority.load()
        rows: list[tuple[str, Path, str]] = []
        env_display = self._normalize_display(os.environ.get("DISPLAY", ""))
        env_xauth = os.environ.get("XAUTHORITY")
        if env_display and env_xauth:
            rows.append((env_display, Path(env_xauth), "environment"))
        rows.extend(self._proc_pairs())

        displays = {d for d, _, _ in rows}
        sockdir = Path("/tmp/.X11-unix")
        if sockdir.is_dir():
            for sock in sockdir.glob("X*"):
                if sock.name[1:].isdigit():
                    displays.add(f":{int(sock.name[1:])}")
        if env_display:
            displays.add(env_display)

        auth_paths: list[Path] = []
        for item in data.get("display", {}).get("xauthority_candidates", []):
            try:
                auth_paths.append(self.authority.resolve(str(item), "display.xauthority_candidates"))
            except ChromieError:
                pass
        auth_paths.append(Path.home() / ".Xauthority")

        existing = {(d, str(a)) for d, a, _ in rows}
        for display in displays:
            for path in auth_paths:
                if (display, str(path)) not in existing:
                    rows.append((display, path, "discovered"))

        rows.sort(key=lambda row: (0 if row[0] == ":88" else 1, 0 if env_display and row[0] == env_display else 1, self._display_number(row[0]), str(row[1])))
        unique, seen = [], set()
        for row in rows:
            key = (row[0], str(row[1]))
            if key not in seen:
                seen.add(key)
                unique.append(row)
        return unique

    def _authenticate(self, display: str, xauthority: Path, source: str) -> DisplaySession | None:
        if not xauthority.is_file():
            return None
        xauth = run_checked(["xauth", "-f", str(xauthority), "list"], timeout=5)
        if xauth.returncode != 0 or "MIT-MAGIC-COOKIE-1" not in xauth.stdout:
            return None
        env = os.environ.copy()
        env["DISPLAY"] = display
        env["XAUTHORITY"] = str(xauthority)
        probe = run_checked(["xdpyinfo", "-display", display], env=env, timeout=5)
        if probe.returncode != 0:
            return None
        return DisplaySession(display=display, xauthority=xauthority, source=source)

    def detect(self) -> DisplaySession:
        attempted = []
        for display, xauth, source in self._candidates():
            attempted.append({"display": display, "xauthority": str(xauth), "source": source})
            session = self._authenticate(display, xauth, source)
            if session:
                return session
        raise ChromieError("AUTHENTICATED_X11_DISPLAY_NOT_FOUND", "no active X11 display passed MIT-MAGIC-COOKIE-1 and xdpyinfo authentication", {"attempted": attempted})
