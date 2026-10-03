from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from .authority import Authority
from .config import Config
from .errors import ChromieError
from .util import atomic_write_json, run_checked, sha256_file

CAP_SYS_ADMIN = 21


def _unescape_mount(value: str) -> str:
    return (
        value.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
    )


class RuntimeImageService:
    def __init__(self, config: Config, authority: Authority):
        self.config = config
        self.authority = authority
        self._verified: dict[str, tuple[tuple[int, int, int, int], str]] = {}

    def _node(self, data: dict[str, Any] | None = None) -> dict[str, Any]:
        data = data or self.authority.load()
        node = data.get("runtime_images")
        if not isinstance(node, dict):
            raise ChromieError("RUNTIME_IMAGE_CONFIG_MISSING", "runtime_images authority is missing")
        layers = node.get("layers")
        if not isinstance(layers, list) or not layers:
            raise ChromieError("RUNTIME_IMAGE_CONFIG_MISSING", "runtime_images.layers is empty")
        names = [str(layer.get("name", "")) for layer in layers]
        if len(names) != len(set(names)) or any(not name for name in names):
            raise ChromieError("RUNTIME_IMAGE_LAYER_INVALID", "runtime image layer names must be unique and non-empty")
        return node

    def _layers(self, data: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        return list(self._node(data)["layers"])

    def _paths(self, data: dict[str, Any] | None = None) -> dict[str, Path]:
        node = self._node(data)
        return {
            "merged": self.authority.resolve(str(node["merged_mount"]), "runtime_images.merged_mount"),
            "upper": self.authority.resolve(str(node["upperdir"]), "runtime_images.upperdir"),
            "work": self.authority.resolve(str(node["workdir"]), "runtime_images.workdir"),
        }

    def _layer_paths(self, layer: dict[str, Any]) -> tuple[Path, Path]:
        name = str(layer["name"])
        image = self.authority.resolve(str(layer["image"]), f"runtime_images.layers.{name}.image")
        mount = self.authority.resolve(str(layer["mount"]), f"runtime_images.layers.{name}.mount")
        return image, mount

    @staticmethod
    def has_cap_sys_admin(status_text: str | None = None) -> bool:
        if status_text is None:
            try:
                status_text = Path("/proc/self/status").read_text(encoding="utf-8")
            except OSError:
                return False
        for line in status_text.splitlines():
            if line.startswith("CapEff:"):
                try:
                    value = int(line.split(":", 1)[1].strip(), 16)
                except ValueError:
                    return False
                return bool(value & (1 << CAP_SYS_ADMIN))
        return False

    @staticmethod
    def parse_mountinfo(text: str) -> dict[str, dict[str, str]]:
        mounts: dict[str, dict[str, str]] = {}
        for line in text.splitlines():
            before, sep, after = line.partition(" - ")
            if not sep:
                continue
            left = before.split()
            right = after.split()
            if len(left) < 6 or len(right) < 3:
                continue
            target = _unescape_mount(left[4])
            mounts[target] = {
                "target": target,
                "mount_options": left[5],
                "fstype": right[0],
                "source": _unescape_mount(right[1]),
                "super_options": right[2],
            }
        return mounts

    def _mounts(self) -> dict[str, dict[str, str]]:
        try:
            text = Path("/proc/self/mountinfo").read_text(encoding="utf-8")
        except OSError:
            text = ""
        return self.parse_mountinfo(text)

    def status(self) -> dict[str, Any]:
        data = self.authority.load()
        paths = self._paths(data)
        mounts = self._mounts()
        layer_status = []
        all_layers = True
        for layer in self._layers(data):
            image, mount = self._layer_paths(layer)
            current = mounts.get(str(mount))
            mounted = bool(current and current.get("fstype") == "squashfs")
            all_layers = all_layers and mounted
            layer_status.append({
                "name": str(layer["name"]),
                "image": str(image),
                "image_exists": image.is_file(),
                "mount": str(mount),
                "mounted": mounted,
                "fstype": current.get("fstype") if current else None,
            })

        merged = mounts.get(str(paths["merged"]))
        overlay_mounted = bool(merged and merged.get("fstype") == "overlay")
        return {
            "layers": layer_status,
            "merged_mount": str(paths["merged"]),
            "overlay_mounted": overlay_mounted,
            "overlay_fstype": merged.get("fstype") if merged else None,
            "cap_sys_admin": self.has_cap_sys_admin(),
            "ready": all_layers and overlay_mounted,
        }

    def verify_images(self, data: dict[str, Any] | None = None) -> dict[str, Any]:
        data = data or self.authority.load()
        evidence = []
        for layer in self._layers(data):
            name = str(layer["name"])
            image, _ = self._layer_paths(layer)
            expected = str(layer.get("sha256", "")).lower()
            if len(expected) != 64 or any(ch not in "0123456789abcdef" for ch in expected):
                raise ChromieError(
                    "RUNTIME_IMAGE_NOT_SEALED",
                    "runtime image layer SHA-256 is not sealed",
                    {"layer": name, "path": str(image)},
                )
            if not image.is_file():
                raise ChromieError(
                    "RUNTIME_IMAGE_MISSING",
                    "sealed local filesystem image is missing; Chromie# will not rehydrate it",
                    {"layer": name, "path": str(image)},
                )
            stat = image.stat()
            identity = (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)
            cached = self._verified.get(name)
            if cached and cached == (identity, expected):
                actual = expected
            else:
                actual = sha256_file(image)
                if actual != expected:
                    raise ChromieError(
                        "RUNTIME_IMAGE_HASH_MISMATCH",
                        "local filesystem image no longer matches its authority seal",
                        {"layer": name, "path": str(image), "expected": expected, "actual": actual},
                    )
                self._verified[name] = (identity, actual)
            evidence.append({"name": name, "path": str(image), "size": stat.st_size, "sha256": actual})
        return {"layers": evidence}

    def seal_images(self) -> dict[str, Any]:
        data = self.authority.load()
        for layer in self._layers(data):
            name = str(layer["name"])
            image, _ = self._layer_paths(layer)
            if not image.is_file():
                raise ChromieError("RUNTIME_IMAGE_MISSING", "cannot seal a missing filesystem image", {"layer": name, "path": str(image)})
            layer["sha256"] = sha256_file(image)
        data["sealed"] = False
        atomic_write_json(self.config.authority_path, data)
        self._verified.clear()
        return self.verify_images(data)

    @staticmethod
    def _require_empty_mountpoint(path: Path, label: str) -> None:
        path.mkdir(parents=True, exist_ok=True)
        first = next(path.iterdir(), None)
        if first is not None:
            raise ChromieError("MOUNTPOINT_NOT_EMPTY", f"{label} must be empty before mounting", {"path": str(path), "first_entry": first.name})

    def _require_mount_capability(self) -> None:
        if not self.has_cap_sys_admin():
            raise ChromieError(
                "MOUNT_CAPABILITY_MISSING",
                "filesystem-image runtime requires CAP_SYS_ADMIN to mount SquashFS and OverlayFS",
                {"capability": "CAP_SYS_ADMIN"},
            )
        if shutil.which("mount") is None or shutil.which("umount") is None:
            raise ChromieError("MOUNT_COMMAND_MISSING", "mount and umount commands are required for filesystem-image runtime")

    def prepare(self) -> dict[str, Any]:
        data = self.authority.load()
        image_evidence = self.verify_images(data)
        current = self.status()
        if current["ready"]:
            return {"reused": True, "images": image_evidence, "mount": current}

        self._require_mount_capability()
        paths = self._paths(data)
        paths["upper"].mkdir(parents=True, exist_ok=True)
        paths["work"].mkdir(parents=True, exist_ok=True)
        if paths["upper"].stat().st_dev != paths["work"].stat().st_dev:
            raise ChromieError("OVERLAY_FILESYSTEM_MISMATCH", "OverlayFS upperdir and workdir must be on the same filesystem")

        mounted_here: list[Path] = []
        try:
            for layer in self._layers(data):
                image, mount = self._layer_paths(layer)
                mount_state = next((x for x in current["layers"] if x["name"] == layer["name"]), None)
                if mount_state and mount_state["mounted"]:
                    continue
                self._require_empty_mountpoint(mount, f"runtime image layer {layer['name']}")
                result = run_checked(["mount", "-t", "squashfs", "-o", "loop,ro", str(image), str(mount)], timeout=30)
                if result.returncode != 0:
                    raise ChromieError(
                        "RUNTIME_IMAGE_MOUNT_FAILED",
                        "failed to mount a sealed SquashFS layer",
                        {"layer": layer["name"], "stderr": result.stderr[-1000:], "returncode": result.returncode},
                    )
                mounted_here.append(mount)

            self._require_empty_mountpoint(paths["merged"], "runtime_images.merged_mount")
            if any(paths["work"].iterdir()):
                raise ChromieError("OVERLAY_WORKDIR_NOT_EMPTY", "OverlayFS workdir must be empty before mounting", {"path": str(paths["work"])})

            lower_mounts = [self._layer_paths(layer)[1] for layer in self._layers(data)]
            options = "lowerdir=" + ":".join(str(path) for path in reversed(lower_mounts))
            options += f",upperdir={paths['upper']},workdir={paths['work']}"
            result = run_checked(["mount", "-t", "overlay", "overlay", "-o", options, str(paths["merged"])], timeout=30)
            if result.returncode != 0:
                raise ChromieError(
                    "RUNTIME_OVERLAY_MOUNT_FAILED",
                    "failed to mount the writable OverlayFS Workbench",
                    {"stderr": result.stderr[-1000:], "returncode": result.returncode},
                )
        except Exception:
            for mount in reversed(mounted_here):
                run_checked(["umount", str(mount)], timeout=15)
            raise

        current = self.status()
        if not current["ready"]:
            raise ChromieError("RUNTIME_IMAGE_MOUNT_VERIFY_FAILED", "runtime filesystem-image stack did not converge to ready", current)
        return {"reused": False, "images": image_evidence, "mount": current}

    def unmount(self) -> dict[str, Any]:
        self._require_mount_capability()
        data = self.authority.load()
        paths = self._paths(data)
        before = self.status()
        if before["overlay_mounted"]:
            result = run_checked(["umount", str(paths["merged"])], timeout=30)
            if result.returncode != 0:
                raise ChromieError("RUNTIME_OVERLAY_UNMOUNT_FAILED", "failed to unmount writable runtime overlay", {"stderr": result.stderr[-1000:]})
        mounts = self._mounts()
        for layer in reversed(self._layers(data)):
            _, mount = self._layer_paths(layer)
            current = mounts.get(str(mount))
            if current and current.get("fstype") == "squashfs":
                result = run_checked(["umount", str(mount)], timeout=30)
                if result.returncode != 0:
                    raise ChromieError("RUNTIME_IMAGE_UNMOUNT_FAILED", "failed to unmount SquashFS layer", {"layer": layer["name"], "stderr": result.stderr[-1000:]})
        return {"before": before, "after": self.status()}
