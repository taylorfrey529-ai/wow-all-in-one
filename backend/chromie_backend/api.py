from __future__ import annotations
import json
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from .config import DEFAULT_ROOT
from .errors import ChromieError
from .runtime import Runtime

class ApiHandler(BaseHTTPRequestHandler):
    server_version = "ChromieSharp/2.1"

    @property
    def runtime(self) -> Runtime:
        return self.server.runtime  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: object) -> None:
        return

    def _send(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _dispatch(self, operation: str, fn: Callable[[], Any]) -> None:
        request_id = str(uuid.uuid4())
        try:
            result = fn()
            self._send(200, {"request_id": request_id, "operation": operation, "success": True, "result": result})
        except ChromieError as exc:
            self._send(exc.http_status, {"request_id": request_id, "operation": operation, "success": False, "error": exc.to_dict()})
        except Exception as exc:
            self._send(500, {"request_id": request_id, "operation": operation, "success": False, "error": {"code": "INTERNAL_ERROR", "message": str(exc)}})

    def do_GET(self) -> None:
        if self.path == "/api/v1/health":
            self._dispatch("health", lambda: {"chromie": "ready", "bind": "127.0.0.1:5290"})
        elif self.path == "/api/v1/status":
            self._dispatch("status", self.runtime.status)
        elif self.path == "/api/v1/image/status":
            self._dispatch("image.status", self.runtime.image.status)
        else:
            self._send(404, {"success": False, "error": {"code": "NOT_FOUND", "message": self.path}})

    def do_POST(self) -> None:
        routes: dict[str, tuple[str, Callable[[], Any]]] = {
            "/api/v1/image/seal": ("image.seal", self.runtime.image.seal_images),
            "/api/v1/image/mount": ("image.mount", self.runtime.image.prepare),
            "/api/v1/image/unmount": ("image.unmount", self.runtime.unmount_image),
            "/api/v1/authority/verify": ("authority.verify", self.runtime.verify),
            "/api/v1/server/start": ("server.start", self.runtime.server.start),
            "/api/v1/server/stop": ("server.stop", self.runtime.server.stop),
            "/api/v1/client/preflight": ("client.preflight", self.runtime.client.preflight),
            "/api/v1/client/launch": ("client.launch", self.runtime.client.launch),
        }
        route = routes.get(self.path)
        if not route:
            self._send(404, {"success": False, "error": {"code": "NOT_FOUND", "message": self.path}})
            return
        self._dispatch(route[0], route[1])

def serve(root: Path | str = DEFAULT_ROOT) -> None:
    runtime = Runtime(root)
    host = runtime.config.raw["api"]["host"]
    port = int(runtime.config.raw["api"]["port"])
    if host != "127.0.0.1" or port != 5290:
        raise ChromieError("API_BIND_POLICY_VIOLATION", "refusing to bind Chromie# anywhere except 127.0.0.1:5290", {"host": host, "port": port})
    httpd = ThreadingHTTPServer((host, port), ApiHandler)
    httpd.runtime = runtime  # type: ignore[attr-defined]
    httpd.serve_forever()
