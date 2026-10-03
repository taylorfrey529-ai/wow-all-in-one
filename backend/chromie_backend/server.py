from __future__ import annotations
import os
import time
from pathlib import Path
from typing import Any
from .authority import Authority
from .config import Config
from .errors import ChromieError
from .processes import matching_processes, start_logged, stop_pid
from .state import StateStore
from .util import tcp_ready, wait_for_ports

class ServerService:
    def __init__(self, config: Config, authority: Authority, state: StateStore):
        self.config = config
        self.authority = authority
        self.state = state

    def readiness(self) -> dict[str, Any]:
        ports = self.config.ports
        ready = {name: tcp_ready("127.0.0.1", port) for name, port in ports.items()}
        return {"host": "127.0.0.1", "ports": ports, "ready": ready, "realm_ready": all(ready.values())}

    def _expected_processes(self, data: dict[str, Any]) -> dict[str, Path]:
        return {
            "mariadb": self.authority.resolve(str(data["mariadb"]["daemon"]), "mariadb.daemon"),
            "authserver": self.authority.resolve(str(data["server"]["authserver"]), "server.authserver"),
            "worldserver": self.authority.resolve(str(data["server"]["worldserver"]), "server.worldserver"),
        }

    @staticmethod
    def _matches_expected(expected: Path) -> list[dict[str, Any]]:
        target = expected.resolve()
        good = []
        for row in matching_processes(expected.name):
            if not row["argv"]:
                continue
            try:
                if Path(row["argv"][0]).resolve() == target:
                    good.append(row)
            except OSError:
                continue
        return good

    def start(self) -> dict[str, Any]:
        authority_evidence = self.authority.verify_server()
        data = self.authority.load()
        expected = self._expected_processes(data)
        before = self.readiness()

        if before["realm_ready"]:
            for name, path in expected.items():
                matches = self._matches_expected(path)
                if len(matches) != 1:
                    raise ChromieError("REALM_PROCESS_AUTHORITY_MISMATCH", "realm ports are live but sealed local process authority is not exactly one per component", {"component": name, "expected": str(path), "matches": matches})
            return {"reused": True, "readiness": before, "authority": authority_evidence}

        for name, port in self.config.ports.items():
            if tcp_ready("127.0.0.1", port) and len(self._matches_expected(expected[name])) != 1:
                raise ChromieError("PORT_OWNED_BY_UNKNOWN_PROCESS", "required realm port is already active but is not owned by the sealed local runtime", {"component": name, "port": port, "expected": str(expected[name])})

        self.config.logs_dir.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        launched: dict[str, int] = {}

        if not tcp_ready("127.0.0.1", self.config.ports["mariadb"]):
            db = data["mariadb"]
            defaults = self.authority.resolve(str(db["defaults_file"]), "mariadb.defaults_file")
            datadir = self.authority.resolve(str(db["datadir"]), "mariadb.datadir")
            proc = start_logged(
                [str(expected["mariadb"]), f"--defaults-file={defaults}", f"--datadir={datadir}", f"--port={self.config.ports['mariadb']}", "--bind-address=127.0.0.1"],
                cwd=self.config.root,
                env=env,
                log_path=self.config.logs_dir / "mariadb.log",
            )
            launched["mariadb"] = proc.pid

        deadline = time.monotonic() + self.config.readiness_timeout
        while time.monotonic() < deadline and not tcp_ready("127.0.0.1", self.config.ports["mariadb"]):
            time.sleep(0.25)
        if not tcp_ready("127.0.0.1", self.config.ports["mariadb"]):
            raise ChromieError("MARIADB_NOT_READY", "sealed local MariaDB failed to become ready", {"launched": launched})

        server = data["server"]
        workdir = self.authority.resolve(str(server["working_directory"]), "server.working_directory")
        if not tcp_ready("127.0.0.1", self.config.ports["authserver"]):
            auth_cfg = self.authority.resolve(str(server["authserver_config"]), "server.authserver_config")
            proc = start_logged([str(expected["authserver"]), "-c", str(auth_cfg)], cwd=workdir, env=env, log_path=self.config.logs_dir / "authserver.log")
            launched["authserver"] = proc.pid
        if not tcp_ready("127.0.0.1", self.config.ports["worldserver"]):
            world_cfg = self.authority.resolve(str(server["worldserver_config"]), "server.worldserver_config")
            proc = start_logged([str(expected["worldserver"]), "-c", str(world_cfg)], cwd=workdir, env=env, log_path=self.config.logs_dir / "worldserver.log")
            launched["worldserver"] = proc.pid

        wait_for_ports([self.config.ports["mariadb"], self.config.ports["authserver"], self.config.ports["worldserver"]], timeout=self.config.readiness_timeout)
        ready = self.readiness()
        self.state.update(server_pids=launched, realm="running")
        return {"reused": False, "launched": launched, "readiness": ready, "authority": authority_evidence}

    def stop(self) -> dict[str, Any]:
        data = self.authority.load()
        expected = self._expected_processes(data)
        stopped = []
        for name in ("worldserver", "authserver", "mariadb"):
            matches = self._matches_expected(expected[name])
            if len(matches) > 1:
                raise ChromieError("DUPLICATE_REALM_PROCESS", "refusing ambiguous stop because multiple sealed-runtime processes are live", {"component": name, "matches": matches})
            if matches:
                stop_pid(int(matches[0]["pid"]))
                stopped.append({"component": name, "pid": matches[0]["pid"]})
        self.state.update(realm="stopped")
        return {"stopped": stopped, "readiness": self.readiness()}
