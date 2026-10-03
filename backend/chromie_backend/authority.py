from __future__ import annotations
import copy
import os
from pathlib import Path
from typing import Any
from .config import Config
from .errors import ChromieError
from .util import atomic_write_json, read_json, require_relative_under, run_checked, sha256_file

HASH_KEYS = (
    ("wine", "launcher", "sha256"),
    ("client", "wow_exe", "sha256"),
    ("workspace", "server_script", "server_script_sha256"),
)

class Authority:
    def __init__(self, config: Config):
        self.config = config

    def load(self) -> dict[str, Any]:
        data = read_json(self.config.authority_path)
        if data.get("schema_version") != 2:
            raise ChromieError("AUTHORITY_SCHEMA_MISMATCH", "authority.json must use schema_version=2", {"path": str(self.config.authority_path)})
        return data

    def resolve(self, value: str, label: str) -> Path:
        return require_relative_under(self.config.root, value, label)

    def _hash_gate(self, data: dict[str, Any], section: str, path_key: str, hash_key: str) -> dict[str, Any]:
        node = data.get(section, {})
        rel = str(node.get(path_key, ""))
        expected = str(node.get(hash_key, "")).lower()
        if not rel:
            raise ChromieError("AUTHORITY_PATH_MISSING", f"{section}.{path_key} is not configured")
        if len(expected) != 64 or any(ch not in "0123456789abcdef" for ch in expected):
            raise ChromieError("AUTHORITY_NOT_SEALED", f"{section}.{hash_key} is not a sealed SHA-256", {"path": rel})
        path = self.resolve(rel, f"{section}.{path_key}")
        if not path.is_file():
            raise ChromieError("MOUNTED_RUNTIME_FILE_MISSING", "critical file is missing from the mounted filesystem-image runtime", {"section": section, "path": str(path)})
        actual = sha256_file(path)
        if actual != expected:
            raise ChromieError("AUTHORITY_HASH_MISMATCH", "mounted runtime file no longer matches its authority seal", {"section": section, "path": str(path), "expected": expected, "actual": actual})
        return {"path": str(path), "sha256": actual}

    @staticmethod
    def _binary_contains(path: Path, text: str) -> bool:
        ascii_target = text.encode("ascii")
        utf16_target = text.encode("utf-16le")
        overlap = max(len(ascii_target), len(utf16_target)) - 1
        tail = b""
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(8 * 1024 * 1024)
                if not chunk:
                    return False
                blob = tail + chunk
                if ascii_target in blob or utf16_target in blob:
                    return True
                tail = blob[-overlap:] if overlap else b""

    def verify_wine(self, data: dict[str, Any] | None = None) -> dict[str, Any]:
        data = data or self.load()
        evidence = self._hash_gate(data, "wine", "launcher", "sha256")
        wine = data["wine"]
        if wine.get("kind") != "qemu32-wine":
            raise ChromieError("WINE_KIND_MISMATCH", "authority must identify the validated qemu32 Wine runtime", {"kind": wine.get("kind")})
        for key in ("wineserver", "qemu_i386", "loader"):
            path = self.resolve(str(wine[key]), f"wine.{key}")
            if not path.is_file():
                raise ChromieError("QEMU32_RUNTIME_INCOMPLETE", "required qemu32 runtime file is missing", {"key": key, "path": str(path)})
        rootfs = self.resolve(str(wine["rootfs"]), "wine.rootfs")
        required = (
            rootfs / "lib/ld-linux.so.2",
            rootfs / "usr/lib/i386-linux-gnu/libEGL.so.1",
            rootfs / "usr/lib/i386-linux-gnu/libGL.so.1",
            rootfs / "usr/lib/i386-linux-gnu/libGLX.so.0",
            rootfs / "usr/lib/i386-linux-gnu/dri/swrast_dri.so",
            rootfs / "usr/share/glvnd/egl_vendor.d/50_mesa.json",
        )
        missing = [str(path) for path in required if not path.exists()]
        if missing:
            raise ChromieError("QEMU32_GRAPHICS_INCOMPLETE", "required Noble i386 graphics surface is missing", {"missing": missing})

        required_version = str(wine.get("required_version", "11.18"))
        result = run_checked([evidence["path"], "--version"], timeout=15)
        combined = (result.stdout + "\n" + result.stderr).strip()
        if result.returncode != 0 or required_version not in combined:
            raise ChromieError("WINE_VERSION_MISMATCH", "sealed qemu32 Wine launcher did not report the required version", {"required": required_version, "output": combined[-500:]})
        evidence.update({"kind": wine["kind"], "version": required_version, "probe": combined})
        return evidence

    def verify_client(self, data: dict[str, Any] | None = None) -> dict[str, Any]:
        data = data or self.load()
        evidence = self._hash_gate(data, "client", "wow_exe", "sha256")
        client = data["client"]
        wow = Path(evidence["path"])
        build = str(client.get("required_build", 12340))
        version = str(client.get("required_version", "3.3.5"))
        if not self._binary_contains(wow, build) or not self._binary_contains(wow, version):
            raise ChromieError("WOW_BUILD_AUTHORITY_FAILED", "sealed Wow.exe does not contain the required build/version evidence", {"required_build": build, "required_version": version})
        realmlist = self.resolve(str(client["realmlist"]), "client.realmlist")
        if not realmlist.is_file():
            raise ChromieError("REALMLIST_MISSING", "ChromieCraft realmlist is missing", {"path": str(realmlist)})
        realm_host = str(client.get("realm_host", "127.0.0.1"))
        text = realmlist.read_text(encoding="utf-8", errors="replace").lower()
        if f"set realmlist {realm_host}".lower() not in text:
            raise ChromieError("REALMLIST_MISMATCH", "client realmlist does not point at the local realm", {"path": str(realmlist), "required": realm_host})
        evidence.update({"build": int(build), "version": version, "realmlist": str(realmlist)})
        return evidence

    def verify_server(self, data: dict[str, Any] | None = None) -> dict[str, Any]:
        data = data or self.load()
        evidence = self._hash_gate(data, "workspace", "server_script", "server_script_sha256")
        path = Path(evidence["path"])
        if not os.access(path, os.X_OK):
            raise ChromieError("SERVER_SCRIPT_NOT_EXECUTABLE", "mounted server.sh is not executable", {"path": str(path)})
        return evidence

    def verify_all(self) -> dict[str, Any]:
        data = self.load()
        if data.get("sealed") is not True:
            raise ChromieError("AUTHORITY_NOT_SEALED", "authority.json is not sealed", {"path": str(self.config.authority_path)})
        return {"wine": self.verify_wine(data), "client": self.verify_client(data), "server": self.verify_server(data)}

    def seal(self) -> dict[str, Any]:
        data = copy.deepcopy(self.load())
        for section, path_key, hash_key in HASH_KEYS:
            node = data.get(section, {})
            rel = str(node.get(path_key, ""))
            if not rel:
                raise ChromieError("AUTHORITY_PATH_MISSING", f"{section}.{path_key} is not configured")
            path = self.resolve(rel, f"{section}.{path_key}")
            if not path.is_file():
                raise ChromieError("MOUNTED_RUNTIME_FILE_MISSING", "cannot seal a missing mounted runtime file", {"section": section, "path": str(path)})
            node[hash_key] = sha256_file(path)
        data["sealed"] = True
        evidence = {"wine": self.verify_wine(data), "client": self.verify_client(data), "server": self.verify_server(data)}
        atomic_write_json(self.config.authority_path, data)
        return evidence
