import time

from app.scan_timeouts import adaptive_timeout, probe_host


def test_adaptive_timeout_clamps_low():
    assert adaptive_timeout(0.1, 5, 30) == 5


def test_adaptive_timeout_clamps_high():
    assert adaptive_timeout(100, 5, 30) == 30


def test_adaptive_timeout_passes_through():
    assert adaptive_timeout(10, 5, 30) == 10


def test_probe_host_returns_elapsed(monkeypatch):
    import app.scan_timeouts as st

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def head(self, url):
            time.sleep(0.01)

    monkeypatch.setattr(st.httpx, "Client", FakeClient)
    elapsed = probe_host("example.com", timeout=1)
    assert elapsed >= 0
