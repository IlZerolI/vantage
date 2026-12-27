from app.scanners.crawler import _same_domain, MAX_PAGES, MAX_DEPTH


def test_same_domain():
    assert _same_domain("example.com", "https://example.com/foo") is True
    assert _same_domain("example.com", "https://other.com/foo") is False


def test_limits():
    assert MAX_PAGES == 30
    assert MAX_DEPTH == 2
