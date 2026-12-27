import pytest
from app.consent import check_consent, is_private_or_internal, normalize_target


def test_normalize_strips_scheme():
    assert normalize_target("https://Example.com/path") == "example.com"


def test_rejects_unconfirmed():
    with pytest.raises(ValueError):
        check_consent("example.com", False)


def test_rejects_private_ip():
    with pytest.raises(ValueError):
        check_consent("192.168.1.1", True)


def test_rejects_localhost():
    with pytest.raises(ValueError):
        check_consent("localhost", True)


def test_rejects_internal_tld():
    with pytest.raises(ValueError):
        check_consent("foo.local", True)


def test_accepts_public_domain():
    host = check_consent("example.com", True)
    assert host == "example.com"


def test_is_private():
    assert is_private_or_internal("10.0.0.1") is True
    assert is_private_or_internal("8.8.8.8") is False
