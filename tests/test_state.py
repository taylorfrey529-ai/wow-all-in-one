import json

from chromie_backend.state import StateStore


def test_state_read_returns_stopped_default(tmp_path):
    store = StateStore(tmp_path / "chromie-state.json")

    assert store.read() == {
        "schema_version": 2,
        "client_session": "stopped",
        "updated_at": None,
    }


def test_state_read_returns_unknown_for_corrupt_json(tmp_path):
    path = tmp_path / "chromie-state.json"
    path.write_text("not json", encoding="utf-8")

    assert StateStore(path).read() == {
        "schema_version": 2,
        "client_session": "unknown",
        "updated_at": None,
    }


def test_state_update_persists_schema_and_timestamp(tmp_path, monkeypatch):
    monkeypatch.setattr("chromie_backend.state.time.time", lambda: 1234)
    path = tmp_path / "state" / "chromie-state.json"

    data = StateStore(path).update(client_session="running", pid=42)

    assert data == {
        "schema_version": 2,
        "client_session": "running",
        "pid": 42,
        "updated_at": 1234,
    }
    assert json.loads(path.read_text(encoding="utf-8")) == data
