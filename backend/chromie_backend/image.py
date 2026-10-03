from __future__ import annotations

import os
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
        self._verified_identity: tuple[int, int, int, int] | None = None
        self._verified_sha256: str | None = None

    def _node(self, data: dict[str, Any] | None = None) -> dict[str, Any]:
        data = data or self.authority.load()
        node = data.get("runtime_image")
        if not isinstance(node, dict):
            raise ChromieError("RUNTIME_IMAGE_CONFIG_MISSING", "runtime_image authority is missing")
        if node.get("format") != "squashfs":
            raise ChromieError(
                "RUNTIME_IMAGE_FORMAT_UNSUPPORTED",
                "Chromie# v2 filesystem-image runtime requires squashfs",
                {"format": node.get("format")},
            )
        return node

    def _paths(self, data: dict[str, Any] | None = None) -> dict[str, Path]:
        node = self._node(data)
        return {
            "image": self.authority.resolve(str(node["image"]), "runtime_image.image"),
            "lower": self.authority.resolve(str(node["lower_mount"]), "runtime_image.lower_mount"),
            "merged": self.authority.resolve(str(node["merged_mount"]), "runtime_image.merged_mount"),
            "upper": self.authority.resolve(str(node["upperdir"]), "runtime_image.upperdir"),
            "work": self.authority.resolve(str(node["workdir"]), "runtime_image.workdir"),
        }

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
        paths = self._paths()
        mounts = self._mounts()
        lower = mounts.get(str(paths["lower"]))
        merged = mounts.get(str(paths["merged"]))
        lower_ready = bool(lower and lower.get("fstype") == "squashfs")
        merged_ready = bool(merged and merged.get("fstype") == "overlay")
        return {
            "image": str(paths["image"]),
            "image_exists": paths["image"].is_file(),
            "lower_mount": str(paths["lower"]),
            "lower_mounted": lower_ready,
            "lower_fstype": lower.get("fstype") if lower else None,
            "merged_mount": str(paths["merged"]),
            "overlay_mounted": merged_ready,
            "overlay_fstype": merged.get("fstype") if merged else None,
            "cap_sys_admin": self.has_cap_sys_admin(),
            "ready": lower_ready and merged_ready,
        }

    def verify_image(self, data: dict[str, Any] | None = None) -> dict[str, Any]:
        data = data or self.authority.load()
        node = self._node(data)
        image = self._paths(data)["image"]
        expected = str(node.get("sha256", "")).lower()
        if len(expected) != 64 or any(ch not in "0123456789abcdef" for ch in expected):
            raise ChromieError(
                "RUNTIME_IMAGE_NOT_SEALED",
                "runtime image SHA-256 is not sealed",
                {"path": str(image)},
            )
        if not image.is_file():
            raise ChromieError(
                "RUNTIME_IMAGE_MISSING",
                "sealed local SquashFS image is missing; Chromie# will not rehydrate it",
                {"path": str(image)},
            )

        stat = image.stat()
        identity = (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)
        if self._verified_identity == identity and self._verified_sha256 == expected:
            actual = expected
        else:
            actual = sha256_file(image)
            if actual != expected:
                raise ChromieError(
                    "RUNTIME_IMAGE_HASH_MISMATCH",
                    "local SquashFS image no longer matches its authority seal",
                    {"path": str(image), "expected": expected, "actual": actual},
                )
            self._verified_identity = identity
            self._verified_sha256 = actual

        return {
            "format": "squashfs",
            "path": str(image),
            "size": stat.st_size,
            "sha256": actual,
        }

    def seal_image(self) -> dict[str, Any]:
        data = self.authority.load()
        node = self._node(data)
        image = self._paths(data)["image"]
        if not image.is_file():
            raise ChromieError(
                "RUNTIME_IMAGE_MISSING",
                "cannot seal a missing filesystem image",
                {"path": str(image)},
            )
        actual = sha256_file(image)
        node["sha256"] = actual
        data["sealed"] = False
        atomic_write_json(self.config.authority_path, data)
        self._verified_identity = None
        self._verified_sha256 = None
        return self.verify_image(data)

    @staticmethod
    def _require_empty_mountpoint(path: Path, label: str) -> None:
        path.mkdir(parents=True, exist_ok=True)
        try:
            nonempty = next(path.iterdir(), None)
        except OSError as exc:
            raise ChromieError("MOUNTPOINT_UNREADABLE", f"cannot inspect {label}", {"path": str(path)}) from exc
        if nonempty is not None:
            raise ChromieError(
                "MOUNTPOINT_NOT_EMPTY",
                f"{label} must be empty before mounting",
                {"path": str(path), "first_entry": nonempty.name},
            )

    def _require_mount_capability(self) -> None:
        if not self.has_cap_sys_admin():
            raise ChromieError(
                "MOUNT_CAPABILITY_MISSING",
                "filesystem-image runtime requires CAP_SYS_ADMIN to mount SquashFS and OverlayFS",
                {"capability": "CAP_SYS_ADMIN"},
            )
        if shutil.which("mount") is None or shutil.which("umount") is None:
            raise ChromieError(
                "MOUNT_COMMAND_MISSING",
                "mount and umount commands are required for filesystem-image runtime",
            )

    def prepare(self) -> dict[str, Any]:
        image_evidence = self.verify_image()
        paths = self._paths()
        current = self.status()

        if current["ready"]:
            return {"reused": True, "image": image_evidence, "mount": current}

        if current["overlay_mounted"] and not current["lower_mounted"]:
            raise ChromieError(
                "RUNTIME_IMAGE_MOUNT_INCONSISTENT",
                "overlay runtime is mounted without its SquashFS lower mount",
                current,
            )

        self._require_mount_capability()
        paths["upper"].mkdir(parents=True, exist_ok=True)
        paths["work"].mkdir(parents=True, exist_ok=True)

        if paths["upper"].stat().st_dev != paths["work"].stat().st_dev:
            raise ChromieError(
                "OVERLAY_FILESYSTEM_MISMATCH",
                "OverlayFS upperdir and workdir must be on the same filesystem",
                {"upper": str(paths["upper"]), "work": str(paths["work"])},
            )

        mounted_lower_here = False
        if not current["lower_mounted"]:
            self._require_empty_mountpoint(paths["lower"], "runtime_image.lower_mount")
            lower = run_checked(
                ["mount", "-t", "squashfs", "-o", "loop,ro", str(paths["image"]), str(paths["lower"])],
                timeout=30,
            )
            if lower.returncode != 0:
                raise ChromieError(
                    "RUNTIME_IMAGE_MOUNT_FAILED",
                    "failed to mount the sealed SquashFS image",
                    {"stderr": lower.stderr[-1000:], "returncode": lower.returncode},
                )
            mounted_lower_here = True

        try:
            self._require_empty_mountpoint(paths["merged"], "runtime_image.merged_mount")
            if any(paths["work"].iterdir()):
                raise ChromieError(
                    "OVERLAY_WORKDIR_NOT_EMPTY",
                    "OverlayFS workdir must be empty before mounting",
                    {"path": str(paths["work"])},
                )
            options = f"lowerdir={paths['lower']},upperdir={paths['upper']},workdir={paths['work']}"
            merged = run_checked(
                ["mount", "-t", "overlay", "overlay", "-o", options, str(paths["merged"])],
                timeout=30,
            )
            if merged.returncode != 0:
                raise ChromieError(
                    "RUNTIME_OVERLAY_MOUNT_FAILED",
                    "failed to mount the writable OverlayFS runtime",
                    {"stderr": merged.stderr[-1000:], "returncode": merged.returncode},
                )
        except Exception:
            if mounted_lower_here:
                run_checked(["umount", str(paths["lower"])], timeout=15)
            raise

        current = self.status()
        if not current["ready"]:
            raise ChromieError(
                "RUNTIME_IMAGE_MOUNT_VERIFY_FAILED",
                "runtime filesystem mounts did not converge to ready",
                current,
            )
        return {"reused": False, "image": image_evidence, "mount": current}

    def unmount(self) -> dict[str, Any]:
        self._require_mount_capability()
        paths = self._paths()
        before = self.status()

        if before["overlay_mounted"]:
            result = run_checked(["umount", str(paths["merged"])], timeout=30)
            if result.returncode != 0:
                raise ChromieError(
                    "RUNTIME_OVERLAY_UNMOUNT_FAILED",
                    "failed to unmount writable runtime overlay",
                    {"stderr": result.stderr[-1000:], "returncode": result.returncode},
                )

        now = self.status()
        if now["lower_mounted"]:
            result = run_checked(["umount", str(paths["lower"])], timeout=30)
            if result.returncode != 0:
                raise ChromieError(
                    "RUNTIME_IMAGE_UNMOUNT_FAILED",
                    "failed to unmount SquashFS runtime image",
                    {"stderr": result.stderr[-1000:], "returncode": result.returncode},
                )

        return {"before": before, "after": self.status()}
