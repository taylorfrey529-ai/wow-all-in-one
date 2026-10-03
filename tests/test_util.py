from pathlib import Path
import pytest
from chromie_backend.errors import ChromieError
from chromie_backend.util import require_relative_under

def test_path_confined_to_workbench(tmp_path: Path):
    assert require_relative_under(tmp_path, "runtime/client/Wow.exe", "client") == (tmp_path / "runtime/client/Wow.exe").resolve()

def test_path_escape_rejected(tmp_path: Path):
    with pytest.raises(ChromieError) as exc:
        require_relative_under(tmp_path, "../outside", "bad")
    assert exc.value.code == "PATH_ESCAPES_WORKBENCH"
