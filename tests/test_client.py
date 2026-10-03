from pathlib import Path

from chromie_backend.client import ClientService


def test_wow_process_matches_linux_path(tmp_path: Path):
    wow = tmp_path / "client" / "Wow.exe"
    row = {"comm": "qemu-i386-static", "argv": ["wine", str(wow.resolve()), "-opengl"]}
    assert ClientService._is_wow_process(row, wow)


def test_wow_process_matches_wine_z_path(tmp_path: Path):
    wow = tmp_path / "client" / "Wow.exe"
    row = {
        "comm": "qemu-i386-static",
        "argv": ["qemu-i386-static", "wine", ClientService._wine_z_path(wow), "-opengl"],
    }
    assert ClientService._is_wow_process(row, wow)


def test_wow_process_rejects_different_client(tmp_path: Path):
    wow = tmp_path / "client" / "Wow.exe"
    other = tmp_path / "other" / "Wow.exe"
    row = {"comm": "qemu-i386-static", "argv": ["wine", ClientService._wine_z_path(other)]}
    assert not ClientService._is_wow_process(row, wow)
