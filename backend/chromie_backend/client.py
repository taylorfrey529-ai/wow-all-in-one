from __future__ import annotations
import time
from pathlib import Path, PureWindowsPath
from typing import Any

from .authority import Authority
from .config import Config
from .display import DisplayService, DisplaySession
from .errors import ChromieError
from .image import RuntimeImageService
from .processes import iter_processes, start_logged
from .server import ServerService
from .state import StateStore
from .util import run_checked


class ClientService:
    def __init__(
        self,
        config: Config,
        authority: Authority,
        image: RuntimeImageService,
        display: DisplayService,
        server: ServerService,
        state: StateStore,
    ):
        self.config = config
        self.authority = authority
        self.image = image
        self.display = display
        self.server = server
        self.state = state

    @staticmethod
    def _wine_z_path(path: Path) -> str:
        return "Z:" + str(path.resolve()).replace("/", "\\")

    @classmethod
    def _is_wow_process(cls, row: dict[str, Any], wow: Path) -> bool:
        argv = [str(value) for value in row.get("argv", [])]
        comm = str(row.get("comm", "")).lower()
        if comm == "wow.exe":
            return True

        linux = str(wow.resolve()).lower()
        windows = cls._wine_z_path(wow).lower()
        for value in argv:
            lowered = value.lower()
            if lowered == linux or lowered == windows:
                return True
            try:
                if PureWindowsPath(value).name.lower() == "wow.exe" and lowered.startswith("z:\\"):
                    if lowered == windows:
                        return True
            except Exception:
                continue
        return False

    def _wow_processes(self) -> list[dict[str, Any]]:
        data = self.authority.load()
        wow = self.authority.resolve(str(data["client"]["wow_exe"]), "client.wow_exe")
        return [row for row in iter_processes() if self._is_wow_process(row, wow)]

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
        raise ChromieError(
            "X11_WINDOW_ENUMERATION_FAILED",
            "neither wmctrl nor xwininfo could enumerate the authenticated display",
            {"display": session.display},
        )

    def session_probe(self, session: DisplaySession | None = None) -> dict[str, Any]:
        data = self.authority.load()
        title = str(data["client"].get("window_title", "World of Warcraft"))
        processes = self._wow_processes()
        if session is None:
            try:
                session = self.display.detect()
            except ChromieError:
                session = None

        windows: list[str] = self._window_lines(session, title) if session else []
        healthy = len(processes) == 1 and len(windows) == 1 and session is not None
        return {
            "processes": [{"pid": row["pid"], "argv": row["argv"][:4]} for row in processes],
            "process_count": len(processes),
            "window_count": len(windows),
            "display": session.display if session else None,
            "xauthority": str(session.xauthority) if session else None,
            "healthy": healthy,
        }

    def preflight(self) -> dict[str, Any]:
        image = self.image.prepare()
        readiness = self.server.readiness()
        if not readiness["realm_ready"]:
            raise ChromieError(
                "REALM_NOT_READY",
                "MariaDB, authserver, and worldserver must all be ready before client launch",
                readiness,
            )

        authority = self.authority.verify_all()
        session = self.display.detect()
        probe = self.session_probe(session)

        if probe["process_count"] > 1 or probe["window_count"] > 1:
            raise ChromieError(
                "DUPLICATE_WOW_SESSION",
                "multiple Wow.exe processes or World of Warcraft windows are live",
                probe,
            )
        if probe["process_count"] != probe["window_count"]:
            raise ChromieError(
                "WOW_SESSION_INCONSISTENT",
                "Wow.exe process/window state is inconsistent",
                probe,
            )

        return {
            "image": image,
            "realm": readiness,
            "authority": authority,
            "display": {
                "display": session.display,
                "xauthority": str(session.xauthority),
                "source": session.source,
                "cookie_protocol": session.cookie_protocol,
            },
            "existing_session": probe,
        }

    def _wine_env(self, session: DisplaySession, data: dict[str, Any]) -> tuple[dict[str, str], Path]:
        wine = data["wine"]
        prefix = self.authority.resolve(str(wine["prefix"]), "wine.prefix")
        prefix.mkdir(parents=True, exist_ok=True)
        loader = self.authority.resolve(str(wine["loader"]), "wine.loader")
        wineserver = self.authority.resolve(str(wine["wineserver"]), "wine.wineserver")
        rootfs = self.authority.resolve(str(wine["rootfs"]), "wine.rootfs")

        env = session.env()
        env["WINEPREFIX"] = str(prefix)
        env["WINEARCH"] = "win32"
        env["WINELOADER"] = str(loader)
        env["WINESERVER"] = str(wineserver)
        env["WINEDEBUG"] = "-all"
        env["WINEDLLOVERRIDES"] = "mscoree,mshtml,winegstreamer="
        env["LIBGL_ALWAYS_SOFTWARE"] = "1"
        env["LIBGL_DRIVERS_PATH"] = str(rootfs / "usr/lib/i386-linux-gnu/dri")
        env.pop("WINELOADERNOEXEC", None)
        return env, prefix

    def _ensure_wine_prefix(self, data: dict[str, Any], session: DisplaySession) -> dict[str, Any]:
        wine = data["wine"]
        launcher = self.authority.resolve(str(wine["launcher"]), "wine.launcher")
        wineserver = self.authority.resolve(str(wine["wineserver"]), "wine.wineserver")
        env, prefix = self._wine_env(session, data)

        server_result = run_checked([str(wineserver), "-p0"], env=env, timeout=15)
        if server_result.returncode != 0:
            raise ChromieError(
                "WINESERVER_START_FAILED",
                "qemu32 wineserver failed to start",
                {"returncode": server_result.returncode, "output": (server_result.stdout + server_result.stderr)[-1500:]},
            )

        system_reg = prefix / "system.reg"
        initialized = system_reg.is_file()
        if not initialized:
            result = run_checked([str(launcher), "wineboot.exe", "-u"], env=env, timeout=60)
            if result.returncode != 0:
                raise ChromieError(
                    "WINEPREFIX_INIT_FAILED",
                    "qemu32 Wine prefix initialization failed",
                    {"returncode": result.returncode, "output": (result.stdout + result.stderr)[-3000:]},
                )
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and not system_reg.is_file():
                time.sleep(0.1)
            if not system_reg.is_file():
                raise ChromieError(
                    "WINEPREFIX_INIT_FAILED",
                    "Wine prefix did not create system.reg",
                    {"prefix": str(prefix)},
                )

        return {
            "prefix": str(prefix),
            "initialized_now": not initialized,
            "system_reg_bytes": system_reg.stat().st_size,
        }

    def launch(self) -> dict[str, Any]:
        preflight = self.preflight()
        session = self.display.detect()
        existing = self.session_probe(session)
        if existing["healthy"]:
            self.state.update(
                client_session="running",
                wow_pid=existing["processes"][0]["pid"],
                display=session.display,
                xauthority=str(session.xauthority),
            )
            return {"reused": True, "session": existing, "preflight": preflight}

        data = self.authority.load()
        wine = data["wine"]
        client = data["client"]
        launcher = self.authority.resolve(str(wine["launcher"]), "wine.launcher")
        wow = self.authority.resolve(str(client["wow_exe"]), "client.wow_exe")
        env, _ = self._wine_env(session, data)
        prefix_evidence = self._ensure_wine_prefix(data, session)

        windows_path = self._wine_z_path(wow)
        proc = start_logged(
            [str(launcher), windows_path, "-opengl"],
            cwd=wow.parent,
            env=env,
            log_path=self.config.logs_dir / "wow-client.log",
        )
        self.state.update(
            client_session="starting",
            launcher_pid=proc.pid,
            display=session.display,
            xauthority=str(session.xauthority),
        )

        deadline = time.monotonic() + self.config.client_window_timeout
        last: dict[str, Any] = {}
        while time.monotonic() < deadline:
            last = self.session_probe(session)
            if last["process_count"] > 1 or last["window_count"] > 1:
                raise ChromieError(
                    "DUPLICATE_WOW_SESSION",
                    "client launch produced duplicate process/window state",
                    last,
                )
            if last["healthy"]:
                self.state.update(
                    client_session="running",
                    wow_pid=last["processes"][0]["pid"],
                    display=session.display,
                    xauthority=str(session.xauthority),
                )
                return {
                    "reused": False,
                    "session": last,
                    "preflight": preflight,
                    "wine_prefix": prefix_evidence,
                }
            time.sleep(0.5)

        self.state.update(client_session="failed")
        raise ChromieError(
            "WOW_WINDOW_NOT_VISIBLE",
            "client launch did not converge to exactly one Wow.exe process and one visible World of Warcraft window",
            last,
        )
