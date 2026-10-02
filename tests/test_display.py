from chromie_backend.display import DisplayService

def test_display_normalization():
    assert DisplayService._normalize_display(":88") == ":88"
    assert DisplayService._normalize_display(":88.0") == ":88"
    assert DisplayService._normalize_display("localhost:89.0") == ":89"
    assert DisplayService._normalize_display("garbage") is None
