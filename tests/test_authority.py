from pathlib import Path
from chromie_backend.authority import Authority

def test_binary_contains_ascii_and_utf16(tmp_path: Path):
    sample = tmp_path / "Wow.exe"
    sample.write_bytes(b"prefix 12340 middle " + "3.3.5".encode("utf-16le") + b" suffix")
    assert Authority._binary_contains(sample, "12340")
    assert Authority._binary_contains(sample, "3.3.5")
    assert not Authority._binary_contains(sample, "99999")
