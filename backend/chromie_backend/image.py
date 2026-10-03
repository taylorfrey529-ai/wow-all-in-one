from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

from .authority import Authority
from .config import Config
from .errors import ChromieError
from .util import atomic_write_json, read_json, run_checked, sha256_file

CAP_SYS_ADMIN = 21


def _unescape_mount(value: str) -> str:
    return (
        value.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\072", ":")
        .replace("\\054", ",")
        .replace("\\134", "\\")
    )


class RuntimeImageService:
    def __init__(self, config: Config, authority: Authority):
        self.config = config
        self.authority = authority
        self._verified: dict[str, tuple[tuple[int, int, int, int, int], str]] = {}

    @staticmethod
    def _valid_sha256(value: str) -> bool:
        value = value.lower()
        return len(value) == 64 and all(ch in "0123456789abcdef" for ch in value)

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
            raise ChromieError(
                "RUNTIME_IMAGE_LAYER_INVALID",
                "runtime image layer names must be unique and non-empty",
            )
        immutable = node.get("immutable_paths", [])
        if not isinstance(immutable, list):
            raise ChromieError(
                "RUNTIME_IMAGE_CONFIG_INVALID",
                "runtime_images.immutable_paths must be a list",
            )
        return node

    def _layers(self, data: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        return list(self._node(data)["layers"])

    def _paths(self, data: dict[str, Any] | None = None) -> dict[str, Path]:
        node = self._node(data)
        return {
            "merged": self.authority.resolve(
                str(node["merged_mount"]), "runtime_images.merged_mount"
            ),
            "upper": self.authority.resolve(
                str(node["upperdir"]), "runtime_images.upperdir"
            ),
            "work": self.authority.resolve(
                str(node["workdir"]), "runtime_images.workdir"
            ),
        }

    def _layer_paths(self, layer: dict[str, Any]) -> tuple[Path, Path]:
        name = str(layer["name"])
        image = self.authority.resolve(
            str(layer["image"]), f"runtime_images.layers.{name}.image"
        )
        mount = self.authority.resolve(
            str(layer["mount"]), f"runtime_images.layers.{name}.mount"
        )
        return image, mount

    def _provenance_path(self, layer: dict[str, Any]) -> Path:
        name = str(layer["name"])
        raw = str(layer.get("provenance", ""))
        if not raw:
            raise ChromieError(
                "RUNTIME_IMAGE_PROVENANCE_MISSING",
                "runtime image layer has no provenance file configured",
                {"layer": name},
            )
        return self.authority.resolve(
            raw, f"runtime_images.layers.{name}.provenance"
        )

    def _verify_provenance(
        self, layer: dict[str, Any], image_sha256: str
    ) -> dict[str, Any]:
        name = str(layer["name"])
        source_expected = str(layer.get("source_sha256", "")).lower()
        if not self._valid_sha256(source_expected):
            raise ChromieError(
                "RUNTIME_IMAGE_SOURCE_AUTHORITY_INVALID",
                "runtime image layer source SHA-256 is missing or malformed",
                {"layer": name, "value": source_expected},
            )

        provenance_path = self._provenance_path(layer)
        provenance = read_json(provenance_path)
        if provenance.get("schema_version") != 1:
            raise ChromieError(
                "RUNTIME_IMAGE_PROVENANCE_INVALID",
                "runtime image provenance schema is unsupported",
                {"layer": name, "path": str(provenance_path)},
            )

        expected = {
            "image_format": "squashfs",
            "layer_kind": name,
            "source_sha256": source_expected,
            "image_sha256": image_sha256,
        }
        mismatches = {
            key: {"expected": value, "actual": provenance.get(key)}
            for key, value in expected.items()
            if provenance.get(key) != value
        }
        if mismatches:
            raise ChromieError(
                "RUNTIME_IMAGE_PROVENANCE_MISMATCH",
                "runtime image provenance does not match configured source/image authority",
                {
                    "layer": name,
                    "path": str(provenance_path),
                    "mismatches": mismatches,
                },
            )

        return {
            "path": str(provenance_path),
            "source_sha256": source_expected,
            "source_kind": provenance.get("source_kind"),
            "source_name": provenance.get("source_name"),
            "source_bytes": provenance.get("source_bytes"),
            "image_sha256": image_sha256,
            "image_bytes": provenance.get("image_bytes"),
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
                "device": left[2],
                "root": _unescape_mount(left[3]),
                "mount_options": left[5],
                "fstype": right[0],
                "source": _unescape_mount(right[1]),
                "super_options": right[2],
            }
        return mounts

    @staticmethod
    def _option_map(value: str) -> dict[str, str | None]:
        result: dict[str, str | None] = {}
        for item in value.split(","):
            if not item:
                continue
            if "=" in item:
                key, raw = item.split("=", 1)
                result[key] = _unescape_mount(raw)
            else:
                result[item] = None
        return result

    def _mounts(self) -> dict[str, dict[str, str]]:
        try:
            text = Path("/proc/self/mountinfo").read_text(encoding="utf-8")
        except OSError:
            text = ""
        return self.parse_mountinfo(text)

    @staticmethod
    def _loop_backing_file(device: str) -> Path | None:
        if not device or ":" not in device:
            return None
        path = Path("/sys/dev/block") / device / "loop" / "backing_file"
        try:
            raw = path.read_text(encoding="utf-8").strip()
        except OSError:
            return None
        if not raw:
            return None
        backing = Path(_unescape_mount(raw))
        if not backing.is_absolute():
            backing = Path("/") / backing
        return backing.resolve(strict=False)

    def _expected_lowerdirs(self, data: dict[str, Any]) -> list[Path]:
        return [
            self._layer_paths(layer)[1].resolve()
            for layer in reversed(self._layers(data))
        ]

    def _upper_conflicts(self, data: dict[str, Any]) -> list[dict[str, str]]:
        node = self._node(data)
        upper = self._paths(data)["upper"]
        conflicts: list[dict[str, str]] = []
        for raw in node.get("immutable_paths", []):
            rel = Path(str(raw))
            if rel.is_absolute() or ".." in rel.parts or not rel.parts:
                raise ChromieError(
                    "RUNTIME_IMAGE_CONFIG_INVALID",
                    "immutable path must be a relative path within the merged runtime",
                    {"path": str(raw)},
                )
            candidate = upper / rel
            if os.path.lexists(candidate):
                conflicts.append(
                    {
                        "immutable_path": rel.as_posix(),
                        "upper_entry": str(candidate),
                    }
                )
        return conflicts

    def status(self) -> dict[str, Any]:
        data = self.authority.load()
        paths = self._paths(data)
        mounts = self._mounts()
        layer_status: list[dict[str, Any]] = []
        all_layers = True

        for layer in self._layers(data):
            image, mount = self._layer_paths(layer)
            current = mounts.get(str(mount))
            mounted_any = current is not None
            fstype_ok = bool(current and current.get("fstype") == "squashfs")
            read_only = bool(
                current and "ro" in current.get("mount_options", "").split(",")
            )
            backing: Path | None = None
            backing_matches = False
            if current and fstype_ok:
                source = Path(current.get("source", "")).resolve(strict=False)
                if source == image.resolve():
                    backing = source
                    backing_matches = True
                else:
                    backing = self._loop_backing_file(current.get("device", ""))
                    backing_matches = bool(
                        backing and backing == image.resolve()
                    )
            valid = fstype_ok and read_only and backing_matches
            all_layers = all_layers and valid
            layer_status.append(
                {
                    "name": str(layer["name"]),
                    "image": str(image),
                    "image_exists": image.is_file(),
                    "mount": str(mount),
                    "mounted_any": mounted_any,
                    "mounted": valid,
                    "valid": valid,
                    "fstype": current.get("fstype") if current else None,
                    "device": current.get("device") if current else None,
                    "source": current.get("source") if current else None,
                    "backing_file": str(backing) if backing else None,
                    "backing_matches": backing_matches,
                    "read_only": read_only,
                }
            )

        merged = mounts.get(str(paths["merged"]))
        overlay_mounted_any = merged is not None
        overlay_fstype_ok = bool(merged and merged.get("fstype") == "overlay")
        options = self._option_map(merged.get("super_options", "")) if merged else {}

        expected_lower = self._expected_lowerdirs(data)
        actual_lower_raw = options.get("lowerdir") if overlay_fstype_ok else None
        actual_lower = (
            [Path(part).resolve() for part in str(actual_lower_raw).split(":")]
            if actual_lower_raw
            else []
        )
        lower_matches = actual_lower == expected_lower

        upper_raw = options.get("upperdir") if overlay_fstype_ok else None
        work_raw = options.get("workdir") if overlay_fstype_ok else None
        upper_matches = bool(
            upper_raw and Path(str(upper_raw)).resolve() == paths["upper"].resolve()
        )
        work_matches = bool(
            work_raw and Path(str(work_raw)).resolve() == paths["work"].resolve()
        )
        overlay_valid = (
            overlay_fstype_ok and lower_matches and upper_matches and work_matches
        )

        conflicts = self._upper_conflicts(data)
        return {
            "layers": layer_status,
            "merged_mount": str(paths["merged"]),
            "overlay_mounted_any": overlay_mounted_any,
            "overlay_mounted": overlay_valid,
            "overlay_valid": overlay_valid,
            "overlay_fstype": merged.get("fstype") if merged else None,
            "overlay_lowerdirs": [str(path) for path in actual_lower],
            "overlay_expected_lowerdirs": [str(path) for path in expected_lower],
            "overlay_upperdir": str(upper_raw) if upper_raw else None,
            "overlay_workdir": str(work_raw) if work_raw else None,
            "upper_conflicts": conflicts,
            "cap_sys_admin": self.has_cap_sys_admin(),
            "ready": all_layers and overlay_valid and not conflicts,
        }

    def verify_images(self, data: dict[str, Any] | None = None) -> dict[str, Any]:
        data = data or self.authority.load()
        evidence = []
        for layer in self._layers(data):
            name = str(layer["name"])
            image, _ = self._layer_paths(layer)
            expected = str(layer.get("sha256", "")).lower()
            if not self._valid_sha256(expected):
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
            identity = (
                stat.st_dev,
                stat.st_ino,
                stat.st_size,
                stat.st_mtime_ns,
                stat.st_ctime_ns,
            )
            cached = self._verified.get(name)
            if cached and cached == (identity, expected):
                actual = expected
            else:
                actual = sha256_file(image)
                if actual != expected:
                    raise ChromieError(
                        "RUNTIME_IMAGE_HASH_MISMATCH",
                        "local filesystem image no longer matches its authority seal",
                        {
                            "layer": name,
                            "path": str(image),
                            "expected": expected,
                            "actual": actual,
                        },
                    )
                self._verified[name] = (identity, actual)
            provenance = self._verify_provenance(layer, actual)
            evidence.append(
                {
                    "name": name,
                    "path": str(image),
                    "size": stat.st_size,
                    "sha256": actual,
                    "source_sha256": layer.get("source_sha256"),
                    "provenance": provenance,
                }
            )
        return {"layers": evidence}

    def seal_images(self) -> dict[str, Any]:
        data = self.authority.load()
        changed = False
        evidence = []

        for layer in self._layers(data):
            name = str(layer["name"])
            image, _ = self._layer_paths(layer)
            if not image.is_file():
                raise ChromieError(
                    "RUNTIME_IMAGE_MISSING",
                    "cannot seal a missing filesystem image",
                    {"layer": name, "path": str(image)},
                )
            actual = sha256_file(image)
            provenance = self._verify_provenance(layer, actual)
            expected = str(layer.get("sha256", "")).lower()
            if expected:
                if not self._valid_sha256(expected):
                    raise ChromieError(
                        "RUNTIME_IMAGE_SEAL_INVALID",
                        "configured image SHA-256 is malformed",
                        {"layer": name, "value": expected},
                    )
                if expected != actual:
                    raise ChromieError(
                        "RUNTIME_IMAGE_HASH_MISMATCH",
                        "refusing to re-bless an image that differs from its existing seal",
                        {
                            "layer": name,
                            "path": str(image),
                            "expected": expected,
                            "actual": actual,
                        },
                    )
            else:
                layer["sha256"] = actual
                changed = True
            evidence.append(
                {
                    "name": name,
                    "path": str(image),
                    "size": image.stat().st_size,
                    "sha256": actual,
                    "provenance": provenance,
                }
            )

        if changed:
            data["sealed"] = False
            atomic_write_json(self.config.authority_path, data)
            self._verified.clear()

        return {"changed": changed, "layers": evidence}

    @staticmethod
    def _require_empty_mountpoint(path: Path, label: str) -> None:
        path.mkdir(parents=True, exist_ok=True)
        first = next(path.iterdir(), None)
        if first is not None:
            raise ChromieError(
                "MOUNTPOINT_NOT_EMPTY",
                f"{label} must be empty before mounting",
                {"path": str(path), "first_entry": first.name},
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

    @staticmethod
    def _raise_mount_conflicts(current: dict[str, Any]) -> None:
        for layer in current["layers"]:
            if layer["mounted_any"] and not layer["valid"]:
                raise ChromieError(
                    "RUNTIME_IMAGE_MOUNT_CONFLICT",
                    "configured layer mountpoint is occupied by the wrong or unverifiable filesystem",
                    layer,
                )
        if current["overlay_mounted_any"] and not current["overlay_valid"]:
            raise ChromieError(
                "RUNTIME_OVERLAY_MOUNT_CONFLICT",
                "configured merged mountpoint is occupied by an unexpected overlay/filesystem",
                current,
            )
        if current["upper_conflicts"]:
            raise ChromieError(
                "RUNTIME_OVERLAY_IMMUTABLE_SHADOW",
                "persistent upper layer attempts to shadow immutable runtime authority",
                {"conflicts": current["upper_conflicts"]},
            )
        if current["overlay_valid"] and not all(
            layer["valid"] for layer in current["layers"]
        ):
            raise ChromieError(
                "RUNTIME_IMAGE_MOUNT_INCONSISTENT",
                "overlay is mounted while one or more lower layers are not authoritative",
                current,
            )

    def prepare(self) -> dict[str, Any]:
        data = self.authority.load()
        image_evidence = self.verify_images(data)
        current = self.status()
        if current["ready"]:
            return {"reused": True, "images": image_evidence, "mount": current}

        self._raise_mount_conflicts(current)
        self._require_mount_capability()

        paths = self._paths(data)
        paths["upper"].mkdir(parents=True, exist_ok=True)
        paths["work"].mkdir(parents=True, exist_ok=True)
        if paths["upper"].stat().st_dev != paths["work"].stat().st_dev:
            raise ChromieError(
                "OVERLAY_FILESYSTEM_MISMATCH",
                "OverlayFS upperdir and workdir must be on the same filesystem",
            )

        mounted_here: list[Path] = []
        overlay_mounted_here = False
        try:
            for layer in self._layers(data):
                image, mount = self._layer_paths(layer)
                mount_state = next(
                    x for x in current["layers"] if x["name"] == layer["name"]
                )
                if mount_state["valid"]:
                    continue
                self._require_empty_mountpoint(
                    mount, f"runtime image layer {layer['name']}"
                )
                result = run_checked(
                    [
                        "mount",
                        "-t",
                        "squashfs",
                        "-o",
                        "loop,ro,nodev,nosuid",
                        str(image),
                        str(mount),
                    ],
                    timeout=30,
                )
                if result.returncode != 0:
                    raise ChromieError(
                        "RUNTIME_IMAGE_MOUNT_FAILED",
                        "failed to mount a sealed SquashFS layer",
                        {
                            "layer": layer["name"],
                            "stderr": result.stderr[-1000:],
                            "returncode": result.returncode,
                        },
                    )
                mounted_here.append(mount)

            layer_check = self.status()
            self._raise_mount_conflicts(layer_check)
            if not all(layer["valid"] for layer in layer_check["layers"]):
                raise ChromieError(
                    "RUNTIME_IMAGE_MOUNT_VERIFY_FAILED",
                    "one or more SquashFS layers did not mount from the configured image",
                    layer_check,
                )

            self._require_empty_mountpoint(
                paths["merged"], "runtime_images.merged_mount"
            )
            if any(paths["work"].iterdir()):
                raise ChromieError(
                    "OVERLAY_WORKDIR_NOT_EMPTY",
                    "OverlayFS workdir must be empty before mounting",
                    {"path": str(paths["work"])},
                )

            lower_mounts = self._expected_lowerdirs(data)
            options = "lowerdir=" + ":".join(str(path) for path in lower_mounts)
            options += f",upperdir={paths['upper']},workdir={paths['work']},nodev,nosuid"
            result = run_checked(
                [
                    "mount",
                    "-t",
                    "overlay",
                    "overlay",
                    "-o",
                    options,
                    str(paths["merged"]),
                ],
                timeout=30,
            )
            if result.returncode != 0:
                raise ChromieError(
                    "RUNTIME_OVERLAY_MOUNT_FAILED",
                    "failed to mount the writable OverlayFS Workbench",
                    {
                        "stderr": result.stderr[-1000:],
                        "returncode": result.returncode,
                    },
                )
            overlay_mounted_here = True

            current = self.status()
            self._raise_mount_conflicts(current)
            if not current["ready"]:
                raise ChromieError(
                    "RUNTIME_IMAGE_MOUNT_VERIFY_FAILED",
                    "runtime filesystem-image stack did not converge to authoritative ready state",
                    current,
                )
        except Exception:
            if overlay_mounted_here:
                run_checked(["umount", str(paths["merged"])], timeout=15)
            for mount in reversed(mounted_here):
                run_checked(["umount", str(mount)], timeout=15)
            raise

        return {"reused": False, "images": image_evidence, "mount": current}

    def unmount(self) -> dict[str, Any]:
        self._require_mount_capability()
        data = self.authority.load()
        paths = self._paths(data)
        before = self.status()
        self._raise_mount_conflicts(before)

        if before["overlay_valid"]:
            result = run_checked(["umount", str(paths["merged"])], timeout=30)
            if result.returncode != 0:
                raise ChromieError(
                    "RUNTIME_OVERLAY_UNMOUNT_FAILED",
                    "failed to unmount writable runtime overlay",
                    {"stderr": result.stderr[-1000:]},
                )

        for layer in reversed(before["layers"]):
            if not layer["valid"]:
                continue
            mount = Path(layer["mount"])
            result = run_checked(["umount", str(mount)], timeout=30)
            if result.returncode != 0:
                raise ChromieError(
                    "RUNTIME_IMAGE_UNMOUNT_FAILED",
                    "failed to unmount SquashFS layer",
                    {
                        "layer": layer["name"],
                        "stderr": result.stderr[-1000:],
                    },
                )

        return {"before": before, "after": self.status()}
