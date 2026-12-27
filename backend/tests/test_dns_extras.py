from app.scanners.dns_scan import _parse_spf, _parse_dmarc


def test_parse_spf():
    out = _parse_spf("v=spf1 include:_spf.google.com -all")
    assert "hard fail" in out


def test_parse_dmarc():
    out = _parse_dmarc("v=DMARC1; p=reject; rua=mailto:x@y.com")
    assert "reject" in out
    assert "reports" in out or "aggregate" in out
