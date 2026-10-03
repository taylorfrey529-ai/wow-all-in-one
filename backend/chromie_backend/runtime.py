from __future__ import annotations
from pathlib import Path
from typing import Any
from .authority import Authority
from .client import ClientService
from .config import Config, DEFAULT_ROOT
from .display import DisplayService
from .server import ServerService
from .state import StateStore

class Runtime:
    def __init__(self, root: Path | str = DEFAULT_ROOT):
        self.config = Config.load(root)
        self.state = StateStore(self.config.state_file)
        self.authority = Authority(self.config)
        self.display = DisplayService(self.authority)
        self.server = ServerService(self.config, self.authority, self.state)
        self.client = ClientService(self.config, self.authority, self.display, self.server, self.state)

    def status(self) -> dict[str, Any]:
        readiness = self.server.readiness()
        state = self.state.read()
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
        live_client = "running" if client.get("healthy") else "stopped"
        if state.get("client_session") != live_client:
            state = self.state.update(client_session=live_client)
        return {"chromie": "ready", "canonical_root": str(self.config.root), "realm": readiness, "display": display, "client": client, "state": state}
