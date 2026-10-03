#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            block = fh.read(4 * 1024 * 1024)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def run(argv: list[str]) -> None:
    subprocess.run(argv, check=True)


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
    output = args.output.resolve()
    expected = args.expected_sha256.lower()

    actual = sha256_file(archive)
    if actual != expected:
        raise SystemExit(f"source SHA-256 mismatch: {actual} != {expected}")
    if output.exists():
        raise SystemExit(f"refusing existing output: {output}")

    mksquashfs = shutil.which(args.mksquashfs)
    if mksquashfs is None:
        raise SystemExit(f"mksquashfs not found: {args.mksquashfs}")

    output.parent.mkdir(parents=True, exist_ok=True)
    temp_output = output.with_name(f".{output.name}.building-{os.getpid()}")
    try:
        temp_output.unlink()
    except FileNotFoundError:
        pass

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

            run([
                mksquashfs,
                str(tmpdir / "image-root"),
                str(temp_output),
                "-comp",
                args.compressor,
                "-b",
                "1M",
                "-no-progress",
            ])

        digest = sha256_file(temp_output)
        os.replace(temp_output, output)
        output.with_suffix(output.suffix + ".sha256").write_text(
            f"{digest}  {output.name}\n",
            encoding="utf-8",
        )
        print(f"source_sha256={actual}")
        print(f"image_sha256={digest}")
        print(f"image_bytes={output.stat().st_size}")
        print(f"output={output}")
        return 0
    except BaseException:
        try:
            temp_output.unlink()
        except FileNotFoundError:
            pass
        raise


if __name__ == "__main__":
    raise SystemExit(main())
