import hashlib
import json
from pathlib import Path

import pytest

from chromie_backend.errors import ChromieError
from chromie_backend.image import RuntimeImageService


class FakeAuthority:
    def __init__(self, root: Path, data: dict):
        self.root = root
        self.data = data

    def load(self):
        return self.data

    def resolve(self, value: str, label: str) -> Path:
        return (self.root / value).resolve()


class FakeConfig:
    pass


def test_cap_sys_admin_detection():
    assert RuntimeImageService.has_cap_sys_admin("CapEff:\t0000000000200000\n")
    assert not RuntimeImageService.has_cap_sys_admin("CapEff:\t0000000000000000\n")
    assert not RuntimeImageService.has_cap_sys_admin("CapEff:\tnot-hex\n")


def test_mountinfo_parsing():
    text = (
        "36 25 7:0 / /work/mount/layers/base ro,relatime - squashfs /dev/loop0 ro\n"
        "37 25 0:42 / /work/mount/runtime rw,relatime - overlay overlay "
        "rw,lowerdir=/g\\072/q\\072/b,upperdir=/u,workdir=/w\n"
    )
    parsed = RuntimeImageService.parse_mountinfo(text)
    assert parsed["/work/mount/layers/base"]["fstype"] == "squashfs"
    assert parsed["/work/mount/layers/base"]["device"] == "7:0"
    assert parsed["/work/mount/runtime"]["fstype"] == "overlay"
    options = RuntimeImageService._option_map(
        parsed["/work/mount/runtime"]["super_options"]
    )
    assert options["lowerdir"] == "/g:/q:/b"


def test_provenance_matches_source_and_image_authority(tmp_path: Path):
    image = tmp_path / "images" / "base.squashfs"
    image.parent.mkdir(parents=True)
    image.write_bytes(b"squashfs-test-image")
    image_sha = hashlib.sha256(image.read_bytes()).hexdigest()
    source_sha = "a" * 64

    provenance = tmp_path / "images" / "base.provenance.json"
    provenance.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "image_format": "squashfs",
                "layer_kind": "base",
                "source_kind": "numbered-tar",
                "source_name": "runtime.tar",
                "source_bytes": 123,
                "source_sha256": source_sha,
                "image_sha256": image_sha,
                "image_bytes": image.stat().st_size,
            }
        ),
        encoding="utf-8",
    )

    layer = {
        "name": "base",
        "image": "images/base.squashfs",
        "provenance": "images/base.provenance.json",
        "source_sha256": source_sha,
        "sha256": image_sha,
        "mount": "mount/layers/base",
    }
    data = {
        "runtime_images": {
            "layers": [layer],
            "merged_mount": "mount/runtime",
            "upperdir": "state/upper",
            "workdir": "state/work",
            "immutable_paths": [],
        }
    }
    svc = RuntimeImageService(FakeConfig(), FakeAuthority(tmp_path, data))
    evidence = svc._verify_provenance(layer, image_sha)
    assert evidence["source_sha256"] == source_sha
    assert evidence["image_sha256"] == image_sha


def test_provenance_mismatch_is_rejected(tmp_path: Path):
    image = tmp_path / "images" / "base.squashfs"
    image.parent.mkdir(parents=True)
    image.write_bytes(b"squashfs-test-image")
    image_sha = hashlib.sha256(image.read_bytes()).hexdigest()

    provenance = tmp_path / "images" / "base.provenance.json"
    provenance.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "image_format": "squashfs",
                "layer_kind": "base",
                "source_sha256": "b" * 64,
                "image_sha256": image_sha,
            }
        ),
        encoding="utf-8",
    )

    layer = {
        "name": "base",
        "image": "images/base.squashfs",
        "provenance": "images/base.provenance.json",
        "source_sha256": "a" * 64,
        "sha256": image_sha,
        "mount": "mount/layers/base",
    }
    data = {
        "runtime_images": {
            "layers": [layer],
            "merged_mount": "mount/runtime",
            "upperdir": "state/upper",
            "workdir": "state/work",
            "immutable_paths": [],
        }
    }
    svc = RuntimeImageService(FakeConfig(), FakeAuthority(tmp_path, data))
    with pytest.raises(ChromieError) as exc:
        svc._verify_provenance(layer, image_sha)
    assert exc.value.code == "RUNTIME_IMAGE_PROVENANCE_MISMATCH"


def test_immutable_upper_shadow_is_detected(tmp_path: Path):
    upper = tmp_path / "state" / "upper"
    target = upper / "wow-private-server" / "server.sh"
    target.parent.mkdir(parents=True)
    target.write_text("override", encoding="utf-8")

    layer = {
        "name": "base",
        "image": "images/base.squashfs",
        "provenance": "images/base.provenance.json",
        "source_sha256": "a" * 64,
        "sha256": "b" * 64,
        "mount": "mount/layers/base",
    }
    data = {
        "runtime_images": {
            "layers": [layer],
            "merged_mount": "mount/runtime",
            "upperdir": "state/upper",
            "workdir": "state/work",
            "immutable_paths": ["wow-private-server/server.sh"],
        }
    }
    svc = RuntimeImageService(FakeConfig(), FakeAuthority(tmp_path, data))
    conflicts = svc._upper_conflicts(data)
    assert conflicts[0]["immutable_path"] == "wow-private-server/server.sh"
