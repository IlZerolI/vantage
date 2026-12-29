import httpx
from app.scanners import headers_scan


class FakeResponse:
    def __init__(self, status=200, headers=None, text="", http_version="HTTP/2"):
        self.status_code = status
        self.headers = headers or {}
        self.text = text
        self.http_version = http_version
        self.url = "https://example.com"


class FakeClient:
    def __init__(self, *a, **k):
        pass
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False
    def get(self, url):
        return FakeResponse(headers={"server": "nginx/1.18.0", "content-security-policy": "default-src *; script-src 'unsafe-inline'"}, text="<script src='https://cdn.example.com/x.js'></script>")


def test_headers_scan_version_and_csp(monkeypatch):
    monkeypatch.setattr(headers_scan.httpx, "Client", FakeClient)
    res = headers_scan.run_headers_scan("example.com")
    ids = [f["id"] for f in res["findings"]]
    assert "header-version-server" in ids
    assert "csp-unsafe-inline" in ids
    assert "csp-wildcard" in ids
    assert "sri-missing" in ids
    assert "cache-missing" in ids
    assert "compression-missing" in ids
    assert "http3-missing" in ids
    assert "redirect-secure" in ids
