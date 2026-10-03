#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path, PurePosixPath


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


def run(argv: list[str]) -> None:
    subprocess.run(argv, check=True)


def validate_archive_paths(archive: Path) -> None:
    result = subprocess.run(
        ["tar", "--zstd", "-tf", str(archive)],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        raise SystemExit(
            "cannot list overlay archive: " + result.stderr[-2000:]
        )
    for raw in result.stdout.splitlines():
        normalized = raw[2:] if raw.startswith("./") else raw
        if not normalized:
            continue
        path = PurePosixPath(normalized)
        if path.is_absolute() or ".." in path.parts:
            raise SystemExit(f"unsafe archive member path: {raw}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build immutable qemu32 or graphics SquashFS correction layer."
    )
    parser.add_argument("archive", type=Path)
    parser.add_argument("--mode", required=True, choices=("qemu32", "graphics"))
    parser.add_argument("--expected-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--mksquashfs", default="mksquashfs")
    parser.add_argument(
        "--compressor",
        default="gzip",
        choices=("gzip", "zstd", "xz", "lz4", "lzo"),
    )
    args = parser.parse_args()

    archive = args.archive.resolve()
    if not archive.is_file():
        raise SystemExit(f"source archive is missing: {archive}")

    output = args.output.resolve()
    provenance = output.with_name(output.stem + ".provenance.json")
    checksum = output.with_suffix(output.suffix + ".sha256")
    for path in (output, provenance, checksum):
        if path.exists():
            raise SystemExit(f"refusing existing output artifact: {path}")

    expected = args.expected_sha256.lower()
    if len(expected) != 64 or any(
        ch not in "0123456789abcdef" for ch in expected
    ):
        raise SystemExit("expected source SHA-256 is malformed")
    actual = sha256_file(archive)
    if actual != expected:
        raise SystemExit(f"source SHA-256 mismatch: {actual} != {expected}")

    validate_archive_paths(archive)

    mksquashfs = shutil.which(args.mksquashfs)
    if mksquashfs is None:
        raise SystemExit(f"mksquashfs not found: {args.mksquashfs}")

    output.parent.mkdir(parents=True, exist_ok=True)
    temp_output = output.with_name(f".{output.name}.building-{os.getpid()}")
    temp_provenance = provenance.with_name(
        f".{provenance.name}.building-{os.getpid()}"
    )
    temp_checksum = checksum.with_name(
        f".{checksum.name}.building-{os.getpid()}"
    )
    for path in (temp_output, temp_provenance, temp_checksum):
        try:
            path.unlink()
        except FileNotFoundError:
            pass

    committed = False
    try:
        with tempfile.TemporaryDirectory(prefix="chromie-image-") as tmp:
            tmpdir = Path(tmp)
            root = tmpdir / "image-root" / "wow-private-server"
            root.mkdir(parents=True)

            if args.mode == "qemu32":
                stage = tmpdir / "qemu-stage"
                stage.mkdir()
                run(["tar", "--zstd", "-xf", str(archive), "-C", str(stage)])
                runtime = stage / "runtime"
                for name in (
                    "qemu-i386-static",
                    "qemu-wine32-bin",
                    "wine-11.18-staging-x86-qemu",
                    "wine32-qemu-rootfs",
                ):
                    source = runtime / name
                    if not source.exists():
                        raise SystemExit(
                            f"qemu32 archive missing required path: {source}"
                        )
                    destination = root / "runtime" / name
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(source), str(destination))

                if not (root / "runtime/qemu-wine32-bin/wine").is_file():
                    raise SystemExit("qemu32 image is missing Wine launcher")
                if not (root / "runtime/qemu-wine32-bin/wineserver").is_file():
                    raise SystemExit("qemu32 image is missing wineserver")
                if not (root / "runtime/qemu-i386-static").is_file():
                    raise SystemExit("qemu32 image is missing qemu-i386-static")
            else:
                target = root / "runtime" / "wine32-qemu-rootfs"
                target.mkdir(parents=True, exist_ok=True)
                run(["tar", "--zstd", "-xf", str(archive), "-C", str(target)])
                for required in (
                    "usr/lib/i386-linux-gnu/libGL.so.1",
                    "usr/lib/i386-linux-gnu/libGLX.so.0",
                    "usr/lib/i386-linux-gnu/libEGL.so.1",
                    "usr/lib/i386-linux-gnu/dri/swrast_dri.so",
                ):
                    if not (target / required).exists():
                        raise SystemExit(
                            f"graphics overlay missing required path: {required}"
                        )

            run(
                [
                    mksquashfs,
                    str(tmpdir / "image-root"),
                    str(temp_output),
                    "-comp",
                    args.compressor,
                    "-b",
                    "1M",
                    "-no-progress",
                ]
            )

        digest = sha256_file(temp_output)
        image_bytes = temp_output.stat().st_size
        provenance_payload = {
            "schema_version": 1,
            "image_format": "squashfs",
            "layer_kind": args.mode,
            "source_kind": "tar.zst",
            "source_name": archive.name,
            "source_bytes": archive.stat().st_size,
            "source_sha256": actual,
            "image_sha256": digest,
            "image_bytes": image_bytes,
            "compressor": args.compressor,
        }
        write_text_fsync(
            temp_provenance,
            json.dumps(provenance_payload, indent=2, sort_keys=True) + "\n",
        )
        write_text_fsync(
            temp_checksum,
            f"{digest}  {output.name}\n",
        )

        promoted: list[Path] = []
        try:
            os.replace(temp_output, output)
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

        print(f"source_sha256={actual}")
        print(f"image_sha256={digest}")
        print(f"image_bytes={image_bytes}")
        print(f"provenance={provenance}")
        print(f"output={output}")
        return 0
    except BaseException:
        if not committed:
            for path in (temp_output, temp_provenance, temp_checksum):
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass
        raise


if __name__ == "__main__":
    raise SystemExit(main())
