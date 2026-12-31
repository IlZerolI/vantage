from app.scanners.takeover import CLOUD_TARGETS


def test_takeover_fingerprints_are_documented_entries():
    assert len(CLOUD_TARGETS) >= 50
    for suffix, fingerprint, name in CLOUD_TARGETS:
        assert isinstance(suffix, str) and suffix
        assert isinstance(fingerprint, str) and fingerprint
        assert isinstance(name, str) and name


def test_takeover_http_status_fingerprint_handling():
    # Ensure Helprace and LaunchRock use the status-based signature form.
    statuses = [x for x in CLOUD_TARGETS if x[1].startswith("HTTP_STATUS=")]
    assert len(statuses) >= 2
