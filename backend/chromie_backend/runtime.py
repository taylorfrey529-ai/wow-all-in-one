from __future__ import annotations
from pathlib import Path
from typing import Any
from .authority import Authority
from .client import ClientService
from .config import Config, DEFAULT_ROOT
from .display import DisplayService
from .errors import ChromieError
from .image import RuntimeImageService
from .server import ServerService
from .state import StateStore

class Runtime:
    def __init__(self, root: Path | str = DEFAULT_ROOT):
        self.config = Config.load(root)
        self.state = StateStore(self.config.state_file)
        self.authority = Authority(self.config)
        self.image = RuntimeImageService(self.config, self.authority)
        self.display = DisplayService(self.authority)
        self.server = ServerService(self.config, self.authority, self.image, self.state)
        self.client = ClientService(self.config, self.authority, self.image, self.display, self.server, self.state)

    def verify(self) -> dict[str, Any]:
        image = self.image.prepare()
        return {"image": image, "authority": self.authority.verify_all()}

    def unmount_image(self) -> dict[str, Any]:
        readiness = self.server.readiness()
        try:
            client = self.client.session_probe(None)
        except Exception as exc:
            client = {"healthy": False, "process_count": None, "error": str(exc)}

        process_count = client.get("process_count")
        if any(readiness["ready"].values()) or (
            isinstance(process_count, int) and process_count > 0
        ):
            raise ChromieError(
                "RUNTIME_IMAGE_BUSY",
                "refusing to unmount the filesystem-image runtime while realm listeners or WoW processes are live",
                {
                    "realm": {"readiness": readiness, "managed": managed},
                    "client": client,
                },
            )
        return self.image.unmount()

    def status(self) -> dict[str, Any]:
        image = self.image.status()
        readiness = self.server.readiness()
        managed: dict[str, Any] | None = None
        if image["ready"]:
            try:
                managed = self.server.managed_status()
            except Exception as exc:
                managed = {"managed_ready": False, "error": str(exc)}
        state = self.state.read()
        display: dict[str, Any]
        client: dict[str, Any]
        if image["ready"]:
            try:
                session = self.display.detect()
                display = {"ready": True, "display": session.display, "xauthority": str(session.xauthority), "source": session.source}
                client = self.client.session_probe(session)
            except Exception as exc:
                display = {"ready": False, "error": str(exc)}
                try:
                    client = self.client.session_probe(None)
                except Exception as probe_exc:
                    client = {"healthy": False, "error": str(probe_exc)}
        else:
            display = {"ready": False, "error": "runtime image stack is not mounted"}
            client = {"healthy": False, "process_count": 0, "window_count": 0}

        live_client = "running" if client.get("healthy") else "stopped"
        if state.get("client_session") != live_client:
            state = self.state.update(client_session=live_client)
        return {
            "chromie": "ready",
            "canonical_root": str(self.config.root),
            "runtime_image": image,
            "realm": readiness,
            "display": display,
            "client": client,
            "state": state,
        }
