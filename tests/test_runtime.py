import pytest

from chromie_backend.errors import ChromieError
from chromie_backend.runtime import Runtime


class FakeServer:
    def readiness(self):
        return {
            "host": "127.0.0.1",
            "ports": {"mariadb": 3306, "authserver": 3724, "worldserver": 8085},
            "ready": {"mariadb": False, "authserver": True, "worldserver": False},
            "realm_ready": False,
        }


class FakeClient:
    def session_probe(self, session):
        return {"healthy": False, "process_count": 0, "window_count": 0}


class FakeImage:
    def __init__(self):
        self.unmounted = False

    def unmount(self):
        self.unmounted = True
        return {"ok": True}


def test_unmount_refuses_live_realm_listener():
    runtime = Runtime.__new__(Runtime)
    runtime.server = FakeServer()
    runtime.client = FakeClient()
    runtime.image = FakeImage()

    with pytest.raises(ChromieError) as exc:
        runtime.unmount_image()
    assert exc.value.code == "RUNTIME_IMAGE_BUSY"
    assert not runtime.image.unmounted
