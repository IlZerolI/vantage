import pytest
from app.scanners.recon import detect_tech
from app.scanners.active_checks import _inject_param, _get_params, SQL_ERRORS
from app.consent import is_private_or_internal, is_private_ip


def test_detect_tech_wordpress():
    headers = {"server": "nginx/1.18.0", "x-powered-by": "PHP/8.1"}
    html = '<meta name="generator" content="WordPress 6.0"><link href="/wp-content/themes/x/style.css">'
    cookies = "wp-settings-1=foo; PHPSESSID=abc"
    tech = detect_tech(headers, html, cookies)
    assert any("WordPress" in t for t in tech)
    assert any("PHP" in t for t in tech)
    assert any("nginx" in t.lower() for t in tech) or any("Server" in t for t in tech)


def test_detect_tech_django():
    headers = {}
    html = '<input type="hidden" name="csrfmiddlewaretoken" value="x">'
    cookies = "csrftoken=abc"
    tech = detect_tech(headers, html, cookies)
    assert any("Django" in t for t in tech)


def test_inject_param():
    url = "https://example.com/search?q=test&id=1"
    out = _inject_param(url, "id", "PAYLOAD")
    assert "id=PAYLOAD" in out
    assert "q=test" in out


def test_get_params_default():
    assert _get_params("https://example.com/") == ["id", "q"]


def test_is_private_ip():
    assert is_private_ip("10.0.0.1") is True
    assert is_private_ip("8.8.8.8") is False
    assert is_private_ip("192.168.1.1") is True


def test_consent_rejects_metadata_ip():
    from app.consent import check_consent
    with pytest.raises(ValueError):
        check_consent("169.254.169.254", True)


def test_sql_errors_list():
    assert "mysql" in SQL_ERRORS
