from chromie_backend.server import ServerService


def test_parse_managed_server_status():
    output = """SERVICE      PID       PORT     STATE
mysql        111       3306     ready
authserver   222       3724     ready
worldserver  333       8085     ready
"""
    rows = ServerService._parse_status(output)
    assert rows["mysql"] == {"pid": "111", "port": "3306", "state": "ready"}
    assert rows["authserver"]["state"] == "ready"
    assert rows["worldserver"]["port"] == "8085"


def test_parse_server_status_preserves_conflict_state():
    output = """SERVICE      PID       PORT     STATE
authserver   -         3724     unmanaged
worldserver  333       8085     conflict
"""
    rows = ServerService._parse_status(output)
    assert rows["authserver"]["state"] == "unmanaged"
    assert rows["worldserver"]["state"] == "conflict"
