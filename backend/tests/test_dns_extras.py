from app.scanners.dns_scan import _parse_spf, _parse_dmarc


def test_parse_spf():
    out = _parse_spf("v=spf1 include:_spf.google.com -all")
    assert "hard fail" in out


def test_parse_dmarc():
    out = _parse_dmarc("v=DMARC1; p=reject; rua=mailto:x@y.com")
    assert "reject" in out
    assert "reports" in out or "aggregate" in out


def test_dns_scan_no_dnssec(monkeypatch):
    import app.scanners.dns_scan as m
    monkeypatch.setattr(m, "_query", lambda domain, rtype: [])
    # avoid AXFR network
    monkeypatch.setattr(m, "_axfr_attempt", lambda domain, ns: [])
    # avoid takeover http
    import app.scanners.dns_scan as d
    res = d.run_dns_scan("example.com")
    ids = [f["id"] for f in res["findings"]]
    assert "dns-no-dnssec" in ids
    assert "dns-no-caa" in ids
