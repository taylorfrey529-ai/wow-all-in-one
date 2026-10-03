from chromie_backend.image import RuntimeImageService


def test_cap_sys_admin_detection():
    assert RuntimeImageService.has_cap_sys_admin("CapEff:\t0000000000200000\n")
    assert not RuntimeImageService.has_cap_sys_admin("CapEff:\t0000000000000000\n")
    assert not RuntimeImageService.has_cap_sys_admin("CapEff:\tnot-hex\n")


def test_mountinfo_parsing():
    text = (
        "36 25 7:0 / /work/mount/layers/base ro,relatime - squashfs /dev/loop0 ro\n"
        "37 25 0:42 / /work/mount/runtime rw,relatime - overlay overlay rw,lowerdir=x\n"
    )
    parsed = RuntimeImageService.parse_mountinfo(text)
    assert parsed["/work/mount/layers/base"]["fstype"] == "squashfs"
    assert parsed["/work/mount/runtime"]["fstype"] == "overlay"
