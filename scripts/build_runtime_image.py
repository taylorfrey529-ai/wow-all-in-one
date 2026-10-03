#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import BinaryIO


def fail(message: str) -> None:
    raise SystemExit(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            block = fh.read(4 * 1024 * 1024)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def write_text_fsync(path: Path, text: str) -> None:
    with path.open("w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())


def find_part(parts_dir: Path, name: str) -> Path | None:
    candidates = [
        parts_dir / name,
        parts_dir / f"{name}.bin",
        parts_dir / f"{name}.tar",
    ]
    present = [p for p in candidates if p.is_file()]
    if len(present) > 1:
        fail(
            f"ambiguous local copies for {name}: "
            + ", ".join(str(p) for p in present)
        )
    return present[0] if present else None


def wait_for_part(parts_dir: Path, part: dict, wait_seconds: float) -> Path:
    name = str(part["name"])
    size = int(part["size"])
    deadline = time.monotonic() + wait_seconds
    last_size: int | None = None
    stable_since: float | None = None

    while True:
        path = find_part(parts_dir, name)
        if path is not None:
            current = path.stat().st_size
            if current == size:
                if last_size == current:
                    if (
                        stable_since is not None
                        and time.monotonic() - stable_since >= 0.5
                    ):
                        return path
                else:
                    stable_since = time.monotonic()
                last_size = current
            elif current > size:
                fail(
                    f"{name}: local size {current} exceeds manifest size {size}"
                )

        if time.monotonic() >= deadline:
            fail(f"{name}: timed out waiting for exact manifest size {size}")
        time.sleep(0.25)


def copy_verified_part(
    path: Path,
    part: dict,
    sink: BinaryIO | None,
    whole: "hashlib._Hash",
) -> tuple[int, bool]:
    expected = str(part["sha256"]).lower()
    if len(expected) != 64 or any(ch not in "0123456789abcdef" for ch in expected):
        fail(f"{part['name']}: malformed manifest SHA-256")

    part_hash = hashlib.sha256()
    count = 0
    with path.open("rb") as fh:
        while True:
            block = fh.read(4 * 1024 * 1024)
            if not block:
                break
            part_hash.update(block)
            count += len(block)

    if count != int(part["size"]):
        fail(f"{part['name']}: size mismatch {count} != {part['size']}")
    actual = part_hash.hexdigest()
    if actual != expected:
        fail(f"{part['name']}: SHA-256 mismatch {actual} != {expected}")

    stream_open = sink is not None
    with path.open("rb") as fh:
        while True:
            block = fh.read(4 * 1024 * 1024)
            if not block:
                break

            # Source authority always includes every logical TAR byte, including
            # legal trailing TAR padding after the end-of-archive records.
            whole.update(block)

            if sink is not None:
                try:
                    sink.write(block)
                except BrokenPipeError:
                    # mksquashfs -tar is allowed to stop reading after the TAR
                    # end-of-archive records. Continue verifying the exact
                    # source byte stream and require a successful child exit
                    # before promoting the image.
                    sink = None
                    stream_open = False

    if sink is not None:
        try:
            sink.flush()
        except BrokenPipeError:
            stream_open = False

    return count, stream_open


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verify numbered TAR volumes and stream them directly into "
            "mksquashfs -tar without reconstructing the logical TAR."
        )
    )
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--parts-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--wait-seconds", type=float, default=0.0)
    parser.add_argument("--consume-parts", action="store_true")
    parser.add_argument(
        "--compressor",
        default="gzip",
        choices=("gzip", "zstd", "xz", "lz4", "lzo"),
    )
    parser.add_argument("--mksquashfs", default="mksquashfs")
    args = parser.parse_args()

    manifest_path = args.manifest.resolve()
    parts_dir = args.parts_dir.resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1:
        fail("unsupported parts manifest schema")

    parts = manifest.get("parts")
    if not isinstance(parts, list) or not parts:
        fail("manifest has no parts")
    indices = [int(p["index"]) for p in parts]
    if indices != list(range(len(parts))):
        fail("manifest part indices are not contiguous from zero")

    logical_name = str(manifest.get("logical_name", ""))
    expected_size = int(manifest["logical_size"])
    expected_sha = str(manifest["logical_sha256"]).lower()
    if not logical_name:
        fail("manifest logical_name is missing")
    if len(expected_sha) != 64 or any(
        ch not in "0123456789abcdef" for ch in expected_sha
    ):
        fail("manifest logical_sha256 is malformed")

    exe = shutil.which(args.mksquashfs)
    if exe is None:
        fail(f"mksquashfs not found: {args.mksquashfs}")

    output = args.output.resolve()
    provenance = output.with_name(output.stem + ".provenance.json")
    checksum = output.with_suffix(output.suffix + ".sha256")
    for path in (output, provenance, checksum):
        if path.exists():
            fail(f"refusing existing output artifact: {path}")

    output.parent.mkdir(parents=True, exist_ok=True)
    temp_image = output.with_name(f".{output.name}.building-{os.getpid()}")
    temp_provenance = provenance.with_name(
        f".{provenance.name}.building-{os.getpid()}"
    )
    temp_checksum = checksum.with_name(
        f".{checksum.name}.building-{os.getpid()}"
    )
    for path in (temp_image, temp_provenance, temp_checksum):
        try:
            path.unlink()
        except FileNotFoundError:
            pass

    cmd = [
        exe,
        "-",
        str(temp_image),
        "-tar",
        "-comp",
        args.compressor,
        "-b",
        "1M",
        "-no-progress",
    ]

    whole = hashlib.sha256()
    total = 0
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE)
    assert proc.stdin is not None
    stream_open = True
    committed = False

    try:
        for part in parts:
            path = wait_for_part(parts_dir, part, args.wait_seconds)
            count, stream_open = copy_verified_part(
                path,
                part,
                proc.stdin if stream_open else None,
                whole,
            )
            total += count
            print(
                f"part={int(part['index']):03d} verified bytes={total}",
                flush=True,
            )

            if not stream_open:
                rc = proc.poll()
                if rc is not None and rc != 0:
                    fail(f"mksquashfs failed with exit code {rc}")

        if stream_open:
            try:
                proc.stdin.close()
            except BrokenPipeError:
                stream_open = False
        else:
            try:
                proc.stdin.close()
            except (BrokenPipeError, ValueError):
                pass

        rc = proc.wait()
        if rc != 0:
            fail(f"mksquashfs failed with exit code {rc}")

        actual_sha = whole.hexdigest()
        if total != expected_size:
            fail(f"logical size mismatch {total} != {expected_size}")
        if actual_sha != expected_sha:
            fail(
                f"logical SHA-256 mismatch {actual_sha} != {expected_sha}"
            )

        image_digest = sha256_file(temp_image)
        image_bytes = temp_image.stat().st_size
        provenance_payload = {
            "schema_version": 1,
            "image_format": "squashfs",
            "layer_kind": "base",
            "source_kind": "numbered-tar",
            "source_name": logical_name,
            "source_bytes": expected_size,
            "source_sha256": actual_sha,
            "parts_manifest": manifest_path.name,
            "parts_count": len(parts),
            "image_sha256": image_digest,
            "image_bytes": image_bytes,
            "compressor": args.compressor,
        }
        write_text_fsync(
            temp_provenance,
            json.dumps(provenance_payload, indent=2, sort_keys=True) + "\n",
        )
        write_text_fsync(
            temp_checksum,
            f"{image_digest}  {output.name}\n",
        )

        promoted: list[Path] = []
        try:
            os.replace(temp_image, output)
            promoted.append(output)
            os.replace(temp_provenance, provenance)
            promoted.append(provenance)
            os.replace(temp_checksum, checksum)
            promoted.append(checksum)
        except BaseException:
            for path in reversed(promoted):
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass
            raise

        committed = True

        if args.consume_parts:
            failures: list[str] = []
            for part in parts:
                path = find_part(parts_dir, str(part["name"]))
                if path is None:
                    continue
                try:
                    path.unlink()
                except OSError as exc:
                    failures.append(f"{path}: {exc}")
            if failures:
                fail(
                    "image committed, but source-part cleanup was incomplete: "
                    + "; ".join(failures)
                )
            print("source_parts_consumed=after_full_verification")

        print(f"logical_sha256={actual_sha}")
        print(f"image_sha256={image_digest}")
        print(f"image_bytes={image_bytes}")
        print(f"provenance={provenance}")
        print(f"output={output}")
        return 0
    except BaseException:
        try:
            proc.stdin.close()
        except Exception:
            pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

        if not committed:
            for path in (temp_image, temp_provenance, temp_checksum):
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass
        raise


if __name__ == "__main__":
    raise SystemExit(main())
