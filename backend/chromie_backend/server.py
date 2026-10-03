from __future__ import annotations
import time
from pathlib import Path
from typing import Any
from .authority import Authority
from .config import Config
from .errors import ChromieError
from .image import RuntimeImageService
from .state import StateStore
from .util import run_checked, tcp_ready, wait_for_ports

class ServerService:
    def __init__(self, config: Config, authority: Authority, image: RuntimeImageService, state: StateStore):
        self.config = config
        self.authority = authority
        self.image = image
        self.state = state

    def readiness(self) -> dict[str, Any]:
        ports = self.config.ports
        ready = {name: tcp_ready("127.0.0.1", port) for name, port in ports.items()}
        return {"host": "127.0.0.1", "ports": ports, "ready": ready, "realm_ready": all(ready.values())}

    def _workspace(self, data: dict[str, Any]) -> Path:
        return self.authority.resolve(str(data["workspace"]["root"]), "workspace.root")

    def _script(self, data: dict[str, Any]) -> Path:
        return self.authority.resolve(str(data["workspace"]["server_script"]), "workspace.server_script")

    def preflight(self) -> dict[str, Any]:
        image = self.image.prepare()
        server = self.authority.verify_server()
        data = self.authority.load()
        script = self._script(data)
        result = run_checked([str(script), "preflight"], cwd=self._workspace(data), timeout=max(120.0, self.config.readiness_timeout))
        if result.returncode != 0:
            raise ChromieError("SERVER_PREFLIGHT_FAILED", "mounted Workbench server preflight failed", {"returncode": result.returncode, "output": (result.stdout + result.stderr)[-3000:]})
        return {"image": image, "authority": server, "output": result.stdout[-3000:]}

    def start(self) -> dict[str, Any]:
        preflight = self.preflight()
        before = self.readiness()
        if before["realm_ready"]:
            return {"reused": True, "readiness": before, "preflight": preflight}

        data = self.authority.load()
        script = self._script(data)
        result = run_checked([str(script), "start"], cwd=self._workspace(data), timeout=max(180.0, self.config.readiness_timeout * 2))
        if result.returncode != 0:
            raise ChromieError("REALM_START_FAILED", "mounted Workbench server start failed", {"returncode": result.returncode, "output": (result.stdout + result.stderr)[-5000:]})

        wait_for_ports(
            [self.config.ports["mariadb"], self.config.ports["authserver"], self.config.ports["worldserver"]],
            timeout=self.config.readiness_timeout,
        )
        ready = self.readiness()
        self.state.update(realm="running")
        return {"reused": False, "readiness": ready, "preflight": preflight, "output": result.stdout[-3000:]}

    def stop(self) -> dict[str, Any]:
        self.image.prepare()
        data = self.authority.load()
        script = self._script(data)
        result = run_checked([str(script), "stop"], cwd=self._workspace(data), timeout=max(120.0, self.config.readiness_timeout))
        if result.returncode != 0:
            raise ChromieError("REALM_STOP_FAILED", "mounted Workbench server stop failed", {"returncode": result.returncode, "output": (result.stdout + result.stderr)[-3000:]})
        deadline = time.monotonic() + self.config.readiness_timeout
        while time.monotonic() < deadline:
            if not any(tcp_ready("127.0.0.1", port) for port in self.config.ports.values()):
                break
            time.sleep(0.25)
        self.state.update(realm="stopped")
        return {"readiness": self.readiness(), "output": result.stdout[-3000:]}
