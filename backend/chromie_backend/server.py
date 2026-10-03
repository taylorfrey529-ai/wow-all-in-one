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
    def __init__(
        self,
        config: Config,
        authority: Authority,
        image: RuntimeImageService,
        state: StateStore,
    ):
        self.config = config
        self.authority = authority
        self.image = image
        self.state = state

    def readiness(self) -> dict[str, Any]:
        ports = self.config.ports
        ready = {
            name: tcp_ready("127.0.0.1", port)
            for name, port in ports.items()
        }
        return {
            "host": "127.0.0.1",
            "ports": ports,
            "ready": ready,
            "realm_ready": all(ready.values()),
        }

    def _workspace(self, data: dict[str, Any]) -> Path:
        return self.authority.resolve(
            str(data["workspace"]["root"]), "workspace.root"
        )

    def _script(self, data: dict[str, Any]) -> Path:
        return self.authority.resolve(
            str(data["workspace"]["server_script"]),
            "workspace.server_script",
        )

    @staticmethod
    def _parse_status(output: str) -> dict[str, dict[str, str]]:
        rows: dict[str, dict[str, str]] = {}
        for line in output.splitlines():
            fields = line.split()
            if len(fields) != 4 or fields[0] == "SERVICE":
                continue
            service, pid, port, state = fields
            rows[service] = {
                "pid": pid,
                "port": port,
                "state": state,
            }
        return rows

    def managed_status(self) -> dict[str, Any]:
        image = self.image.status()
        if not image.get("ready"):
            raise ChromieError(
                "RUNTIME_IMAGE_NOT_READY",
                "cannot verify realm ownership before the filesystem-image stack is ready",
                image,
            )

        data = self.authority.load()
        script = self._script(data)
        result = run_checked(
            [str(script), "status"],
            cwd=self._workspace(data),
            timeout=30,
        )
        if result.returncode != 0:
            raise ChromieError(
                "REALM_STATUS_FAILED",
                "mounted Workbench server status command failed",
                {
                    "returncode": result.returncode,
                    "output": (result.stdout + result.stderr)[-3000:],
                },
            )

        rows = self._parse_status(result.stdout)
        expected = {
            "mysql": self.config.ports["mariadb"],
            "authserver": self.config.ports["authserver"],
            "worldserver": self.config.ports["worldserver"],
        }
        mismatches: dict[str, Any] = {}
        for service, port in expected.items():
            row = rows.get(service)
            if row is None:
                mismatches[service] = {
                    "expected_port": port,
                    "expected_state": "ready",
                    "actual": None,
                }
                continue
            if row["port"] != str(port) or row["state"] != "ready":
                mismatches[service] = {
                    "expected_port": port,
                    "expected_state": "ready",
                    "actual": row,
                }

        return {
            "managed_ready": not mismatches,
            "services": rows,
            "mismatches": mismatches,
            "output": result.stdout[-3000:],
        }

    def assert_ready(self) -> dict[str, Any]:
        readiness = self.readiness()
        if not readiness["realm_ready"]:
            raise ChromieError(
                "REALM_NOT_READY",
                "MariaDB, authserver, and worldserver are not all listening on the required loopback ports",
                readiness,
            )

        managed = self.managed_status()
        if not managed["managed_ready"]:
            raise ChromieError(
                "REALM_AUTHORITY_MISMATCH",
                "required ports are live but the mounted Workbench does not report all services as managed and ready",
                {
                    "readiness": readiness,
                    "managed": managed,
                },
            )

        return {
            "readiness": readiness,
            "managed": managed,
        }

    def preflight(self) -> dict[str, Any]:
        image = self.image.prepare()
        server = self.authority.verify_server()
        data = self.authority.load()
        script = self._script(data)
        result = run_checked(
            [str(script), "preflight"],
            cwd=self._workspace(data),
            timeout=max(120.0, self.config.readiness_timeout),
        )
        if result.returncode != 0:
            raise ChromieError(
                "SERVER_PREFLIGHT_FAILED",
                "mounted Workbench server preflight failed",
                {
                    "returncode": result.returncode,
                    "output": (result.stdout + result.stderr)[-3000:],
                },
            )
        return {
            "image": image,
            "authority": server,
            "output": result.stdout[-3000:],
        }

    def start(self) -> dict[str, Any]:
        preflight = self.preflight()
        before = self.readiness()
        if before["realm_ready"]:
            managed = self.assert_ready()
            return {
                "reused": True,
                "readiness": before,
                "managed": managed,
                "preflight": preflight,
            }

        data = self.authority.load()
        script = self._script(data)
        result = run_checked(
            [str(script), "start"],
            cwd=self._workspace(data),
            timeout=max(180.0, self.config.readiness_timeout * 2),
        )
        if result.returncode != 0:
            raise ChromieError(
                "REALM_START_FAILED",
                "mounted Workbench server start failed",
                {
                    "returncode": result.returncode,
                    "output": (result.stdout + result.stderr)[-5000:],
                },
            )

        wait_for_ports(
            [
                self.config.ports["mariadb"],
                self.config.ports["authserver"],
                self.config.ports["worldserver"],
            ],
            timeout=self.config.readiness_timeout,
        )
        managed = self.assert_ready()
        self.state.update(realm="running")
        return {
            "reused": False,
            "readiness": managed["readiness"],
            "managed": managed,
            "preflight": preflight,
            "output": result.stdout[-3000:],
        }

    def stop(self) -> dict[str, Any]:
        self.image.prepare()
        data = self.authority.load()
        script = self._script(data)
        result = run_checked(
            [str(script), "stop"],
            cwd=self._workspace(data),
            timeout=max(120.0, self.config.readiness_timeout),
        )
        if result.returncode != 0:
            raise ChromieError(
                "REALM_STOP_FAILED",
                "mounted Workbench server stop failed",
                {
                    "returncode": result.returncode,
                    "output": (result.stdout + result.stderr)[-3000:],
                },
            )

        deadline = time.monotonic() + self.config.readiness_timeout
        while time.monotonic() < deadline:
            if not any(
                tcp_ready("127.0.0.1", port)
                for port in self.config.ports.values()
            ):
                break
            time.sleep(0.25)

        readiness = self.readiness()
        if any(readiness["ready"].values()):
            raise ChromieError(
                "REALM_STOP_INCOMPLETE",
                "one or more required realm ports remained live after Workbench stop",
                readiness,
            )

        self.state.update(realm="stopped")
        return {
            "readiness": readiness,
            "output": result.stdout[-3000:],
        }
