#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import BinaryIO


def fail(message: str) -> "NoReturn":
    raise SystemExit(message)


def find_part(parts_dir: Path, name: str) -> Path | None:
    candidates = [parts_dir / name, parts_dir / f"{name}.bin", parts_dir / f"{name}.tar"]
    present = [p for p in candidates if p.is_file()]
    if len(present) > 1:
        fail(f"ambiguous local copies for {name}: {', '.join(str(p) for p in present)}")
    return present[0] if present else None


def wait_for_part(parts_dir: Path, part: dict, wait_seconds: float) -> Path:
    name = str(part["name"])
    size = int(part["size"])
    deadline = time.monotonic() + wait_seconds
    last_size = None
    stable_since = None

    while True:
        path = find_part(parts_dir, name)
        if path is not None:
            current = path.stat().st_size
            if current == size:
                if last_size == current:
                    if stable_since is not None and time.monotonic() - stable_since >= 0.5:
                        return path
                else:
                    stable_since = time.monotonic()
                last_size = current
            elif current > size:
                fail(f"{name}: local size {current} exceeds manifest size {size}")

        if time.monotonic() >= deadline:
            fail(f"{name}: timed out waiting for exact manifest size {size}")
        time.sleep(0.25)


def copy_verified_part(path: Path, part: dict, sink: BinaryIO, whole: "hashlib._Hash") -> int:
    expected = str(part["sha256"]).lower()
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

    with path.open("rb") as fh:
        while True:
            block = fh.read(4 * 1024 * 1024)
            if not block:
                break
            sink.write(block)
            whole.update(block)
    sink.flush()
    return count


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify numbered TAR volumes and stream them directly into mksquashfs -tar."
    )
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--parts-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--wait-seconds", type=float, default=0.0)
    parser.add_argument("--consume-parts", action="store_true")
    parser.add_argument("--compressor", default="gzip", choices=("gzip", "zstd", "xz", "lz4", "lzo"))
    parser.add_argument("--mksquashfs", default="mksquashfs")
    args = parser.parse_args()

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1:
        fail("unsupported parts manifest schema")
    parts = manifest.get("parts")
    if not isinstance(parts, list) or not parts:
        fail("manifest has no parts")

    indices = [int(p["index"]) for p in parts]
    if indices != list(range(len(parts))):
        fail("manifest part indices are not contiguous from zero")

    exe = shutil.which(args.mksquashfs)
    if exe is None:
        fail(f"mksquashfs not found: {args.mksquashfs}")

    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        fail(f"refusing existing output: {output}")
    temp = output.with_name(f".{output.name}.building-{os.getpid()}")
    if temp.exists():
        temp.unlink()

    cmd = [
        exe,
        "-",
        str(temp),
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

    try:
        for part in parts:
            path = wait_for_part(args.parts_dir, part, args.wait_seconds)
            total += copy_verified_part(path, part, proc.stdin, whole)
            print(f"part={int(part['index']):03d} verified bytes={total}", flush=True)
        proc.stdin.close()
        rc = proc.wait()
        if rc != 0:
            fail(f"mksquashfs failed with exit code {rc}")

        expected_size = int(manifest["logical_size"])
        expected_sha = str(manifest["logical_sha256"]).lower()
        actual_sha = whole.hexdigest()
        if total != expected_size:
            fail(f"logical size mismatch {total} != {expected_size}")
        if actual_sha != expected_sha:
            fail(f"logical SHA-256 mismatch {actual_sha} != {expected_sha}")

        image_sha = hashlib.sha256()
        with temp.open("rb") as fh:
            while True:
                block = fh.read(4 * 1024 * 1024)
                if not block:
                    break
                image_sha.update(block)

        os.replace(temp, output)
        digest = image_sha.hexdigest()
        sidecar = output.with_suffix(output.suffix + ".sha256")
        sidecar.write_text(f"{digest}  {output.name}\n", encoding="utf-8")

        if args.consume_parts:
            for part in parts:
                path = find_part(args.parts_dir, str(part["name"]))
                if path is not None:
                    path.unlink()
            print("source_parts_consumed=after_full_verification")

        print(f"logical_sha256={actual_sha}")
        print(f"image_sha256={digest}")
        print(f"image_bytes={output.stat().st_size}")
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
        try:
            temp.unlink()
        except FileNotFoundError:
            pass
        raise


if __name__ == "__main__":
    raise SystemExit(main())
