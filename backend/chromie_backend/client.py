from __future__ import annotations
import time
from typing import Any
from .authority import Authority
from .config import Config
from .display import DisplayService, DisplaySession
from .errors import ChromieError
from .processes import matching_processes, start_logged
from .server import ServerService
from .state import StateStore
from .util import run_checked

class ClientService:
    def __init__(self, config: Config, authority: Authority, display: DisplayService, server: ServerService, state: StateStore):
        self.config = config
        self.authority = authority
        self.display = display
        self.server = server
        self.state = state

    def _wow_processes(self) -> list[dict[str, Any]]:
        return matching_processes("Wow.exe")

    def _window_lines(self, session: DisplaySession, title: str) -> list[str]:
        env = session.env()
        for argv in (["wmctrl", "-l"], ["xwininfo", "-root", "-tree"]):
            try:
                result = run_checked(argv, env=env, timeout=5)
            except ChromieError as exc:
                if exc.code == "COMMAND_MISSING":
                    continue
                raise
            if result.returncode == 0:
                return [line for line in result.stdout.splitlines() if title.lower() in line.lower()]
        raise ChromieError("X11_WINDOW_ENUMERATION_FAILED", "neither wmctrl nor xwininfo could enumerate the authenticated display", {"display": session.display})

    def session_probe(self, session: DisplaySession | None = None) -> dict[str, Any]:
        title = str(self.authority.load()["client"].get("window_title", "World of Warcraft"))
        processes = self._wow_processes()
        if session is None:
            try:
                session = self.display.detect()
            except ChromieError:
                session = None
        windows: list[str] = self._window_lines(session, title) if session else []
        healthy = len(processes) == 1 and len(windows) == 1 and session is not None
        return {
            "processes": [{"pid": row["pid"], "argv": row["argv"][:2]} for row in processes],
            "process_count": len(processes),
            "window_count": len(windows),
            "display": session.display if session else None,
            "xauthority": str(session.xauthority) if session else None,
            "healthy": healthy,
        }

    def preflight(self) -> dict[str, Any]:
        readiness = self.server.readiness()
        if not readiness["realm_ready"]:
            raise ChromieError("REALM_NOT_READY", "MariaDB, authserver, and worldserver must all be ready before client launch", readiness)
        authority = self.authority.verify_all()
        session = self.display.detect()
        probe = self.session_probe(session)
        if probe["process_count"] > 1 or probe["window_count"] > 1:
            raise ChromieError("DUPLICATE_WOW_SESSION", "multiple Wow.exe processes or World of Warcraft windows are live", probe)
        if probe["process_count"] != probe["window_count"]:
            raise ChromieError("WOW_SESSION_INCONSISTENT", "Wow.exe process/window state is inconsistent", probe)
        return {
            "realm": readiness,
            "authority": authority,
            "display": {"display": session.display, "xauthority": str(session.xauthority), "source": session.source, "cookie_protocol": session.cookie_protocol},
            "existing_session": probe,
        }

    def launch(self) -> dict[str, Any]:
        preflight = self.preflight()
        session = self.display.detect()
        existing = self.session_probe(session)
        if existing["healthy"]:
            self.state.update(client_session="running", wow_pid=existing["processes"][0]["pid"], display=session.display, xauthority=str(session.xauthority))
            return {"reused": True, "session": existing, "preflight": preflight}

        data = self.authority.load()
        wine, client = data["wine"], data["client"]
        launcher = self.authority.resolve(str(wine["launcher"]), "wine.launcher")
        wow = self.authority.resolve(str(client["wow_exe"]), "client.wow_exe")
        prefix = self.authority.resolve(str(wine["prefix"]), "wine.prefix")
        prefix.mkdir(parents=True, exist_ok=True)

        env = session.env()
        env["WINEPREFIX"] = str(prefix)
        env["WINEDEBUG"] = "-all"
        proc = start_logged([str(launcher), str(wow)], cwd=wow.parent, env=env, log_path=self.config.logs_dir / "wow-client.log")
        self.state.update(client_session="starting", launcher_pid=proc.pid, display=session.display, xauthority=str(session.xauthority))

        deadline = time.monotonic() + self.config.client_window_timeout
        last: dict[str, Any] = {}
        while time.monotonic() < deadline:
            last = self.session_probe(session)
            if last["process_count"] > 1 or last["window_count"] > 1:
                raise ChromieError("DUPLICATE_WOW_SESSION", "client launch produced duplicate process/window state", last)
            if last["healthy"]:
                self.state.update(client_session="running", wow_pid=last["processes"][0]["pid"], display=session.display, xauthority=str(session.xauthority))
                return {"reused": False, "session": last, "preflight": preflight}
            time.sleep(0.5)

        self.state.update(client_session="failed")
        raise ChromieError("WOW_WINDOW_NOT_VISIBLE", "client launch did not converge to exactly one Wow.exe process and one visible World of Warcraft window", last)
