from datetime import datetime

from app import main
from app.main import app
from app.schemas import ScanResult
from fastapi.testclient import TestClient

client = TestClient(app)


def test_phase_timeout_constants():
    from app.scan_runner import DNS_TIMEOUT, RECON_TIMEOUT, WEBCONFIG_TIMEOUT, PHASE_TIMEOUTS
    assert DNS_TIMEOUT == 45
    assert RECON_TIMEOUT == 30
    assert WEBCONFIG_TIMEOUT == 30
    assert PHASE_TIMEOUTS["dns"] == DNS_TIMEOUT


def test_fail_soft_records_skipped_phase(monkeypatch):
    import app.scanners.dns_scan as dns_scan
    import app.scanners.subdomains as subdomains
    import app.scanners.recon as recon

    monkeypatch.setattr(dns_scan, "run_dns_scan", lambda domain: {"findings": [], "A": ["93.184.216.34"]})
    monkeypatch.setattr(subdomains, "run_subdomain_scan", lambda domain: {"subdomains": [], "findings": []})

    def boom(domain):
        raise RuntimeError("recon failed")

    monkeypatch.setattr(recon, "run_recon_scan", boom)

    from app.scan_runner import run_scan
    result = run_scan("example.com", True, options={"phases": ["recon"]})
    assert "Recon and fingerprinting" in result.skipped_phases
    assert any(getattr(f, "id", None) == "recon-error" for f in result.findings)


def test_retry_phase_dns(monkeypatch):
    def fake_run_scan(domain, confirmed, github_user=None, options=None, progress_cb=None):
        return ScanResult(
            domain=domain,
            created_at=datetime.utcnow().isoformat(),
            status="done",
            findings=[],
            dns={},
            subdomains=[],
            tls={},
            headers={},
            ports=[],
            github={},
            recon={},
            webconfig={},
            active={},
            crawled={},
            report={},
            options=options or {},
            duration_seconds=1.0,
            phase_timings={},
            skipped_phases=["DNS and subdomains"],
        )

    monkeypatch.setattr(main, "run_scan", fake_run_scan)

    import app.scanners.dns_scan as dns_scan
    monkeypatch.setattr(dns_scan, "run_dns_scan", lambda domain: {"findings": [], "A": ["93.184.216.34"]})

    r = client.post("/api/scan", json={"domain": "example.com", "confirmed": True})
    assert r.status_code == 200
    scan_id = r.json()["id"]

    r = client.post(f"/api/scans/{scan_id}/retry-phase/dns")
    assert r.status_code == 200
    data = r.json()
    assert data["ok"] is True
    assert data["phase"] == "dns"
