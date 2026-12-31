"""Retry a single scan phase for an existing scan."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .db import SessionLocal
from .models import Scan
from .scan_runner import _run_phase, _skip
from .scan_runner import (DNS_TIMEOUT, SUBDOMAIN_TIMEOUT, RECON_TIMEOUT, TLS_TIMEOUT,
                          HEADERS_TIMEOUT, WEBCONFIG_TIMEOUT, ACTIVE_TIMEOUT, DEEP_TIMEOUT,
                          TAKEOVER_TIMEOUT, GITHUB_TIMEOUT)

router = APIRouter()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


PHASE_TIMING_LABEL = {
    "dns": "DNS and subdomains",
    "subdomains": "Subdomains",
    "recon": "Recon and fingerprinting",
    "tls": "TLS audit",
    "webconfig": "Web configuration",
    "active": "Active web checks",
    "deep": "Deep checks",
    "takeover": "Subdomain takeover",
    "github": "Exposure",
}

PHASE_TIMEOUTS = {
    "dns": DNS_TIMEOUT,
    "subdomains": SUBDOMAIN_TIMEOUT,
    "recon": RECON_TIMEOUT,
    "tls": TLS_TIMEOUT,
    "webconfig": WEBCONFIG_TIMEOUT,
    "active": ACTIVE_TIMEOUT,
    "deep": DEEP_TIMEOUT,
    "takeover": TAKEOVER_TIMEOUT,
    "github": GITHUB_TIMEOUT,
}

def _matches_phase(finding, phase_key, phase_label):
    if finding.get("phase_key"):
        return finding.get("phase_key") == phase_key
    fid = str(finding.get("id") or "")
    if phase_key == "dns":
        return fid.startswith("dns-")
    if phase_key == "subdomains":
        return fid.startswith("subdomain")
    if phase_key == "recon":
        return fid.startswith("recon-")
    if phase_key == "tls":
        return fid.startswith("tls-")
    if phase_key == "webconfig":
        return fid.startswith(("header", "webconfig", "cookie", "cors", "cve-", "quick-wins", "dir-listing", "headers-grade"))
    if phase_key == "active":
        return fid.startswith("active-")
    if phase_key == "deep":
        return fid.startswith("deep-")
    if phase_key == "takeover":
        return fid.startswith("takeover")
    if phase_key == "github":
        return fid.startswith("github-")
    return finding.get("phase") == phase_label

PHASE_FINDING_PHASE = {
    "dns": "Reconnaissance",
    "subdomains": "Reconnaissance",
    "recon": "Reconnaissance",
    "tls": "TLS audit",
    "webconfig": "Web configuration",
    "active": "Active checks",
    "deep": "Deep checks",
    "takeover": "Subdomain takeover",
    "github": "Exposure",
}


@router.post("/api/scans/{scan_id}/retry-phase/{phase_key}")
def retry_phase(scan_id: int, phase_key: str, db: Session = Depends(get_db)):
    if phase_key not in PHASE_FINDING_PHASE:
        raise HTTPException(status_code=400, detail="Unknown phase")
    row = db.get(Scan, scan_id)
    if not row:
        raise HTTPException(status_code=404, detail="Scan not found")
    from .main import load_scan
    data = load_scan(db, scan_id)
    if not data:
        raise HTTPException(status_code=404, detail="Scan not ready")
    domain = data.get("domain")
    opts = data.get("options") or {}
    auth_headers = {}
    crawled = data.get("crawled") or {}
    subdomains_list = data.get("subdomains") or []
    github_user = opts.get("github_user")
    new_findings = []
    err = None
    timed_out = False
    elapsed = 0.0
    res = None
    try:
        if phase_key == "dns":
            from .scanners import dns_scan
            res, err, timed_out, elapsed = _run_phase("DNS", dns_scan.run_dns_scan, PHASE_TIMEOUTS["dns"], domain)
            if not err and isinstance(res, dict):
                data["dns"] = res
                new_findings = res.get("findings", []) if isinstance(res.get("findings"), list) else []
        elif phase_key == "subdomains":
            from .scanners import subdomains
            res, err, timed_out, elapsed = _run_phase("Subdomains", subdomains.run_subdomain_scan, PHASE_TIMEOUTS["subdomains"], domain)
            if not err and isinstance(res, dict):
                data["subdomains"] = res.get("subdomains", data.get("subdomains", []))
                new_findings = res.get("findings", []) if isinstance(res.get("findings"), list) else []
        elif phase_key == "recon":
            from .scanners import recon
            res, err, timed_out, elapsed = _run_phase("Recon", recon.run_recon_scan, PHASE_TIMEOUTS["recon"], domain)
            if not err and isinstance(res, dict):
                data["recon"] = res
                new_findings = res.get("findings", []) if isinstance(res.get("findings"), list) else []
        elif phase_key == "tls":
            from .scanners import tls_scan
            res, err, timed_out, elapsed = _run_phase("TLS", tls_scan.run_tls_scan, PHASE_TIMEOUTS["tls"], domain)
            if not err and isinstance(res, dict):
                data["tls"] = res
                new_findings = res.get("findings", []) if isinstance(res.get("findings"), list) else []
        elif phase_key == "webconfig":
            from .scanners import webconfig
            res, err, timed_out, elapsed = _run_phase("WebConfig", webconfig.run_webconfig_scan, PHASE_TIMEOUTS["webconfig"], domain)
            if not err and isinstance(res, dict):
                data["webconfig"] = res
                new_findings = res.get("findings", []) if isinstance(res.get("findings"), list) else []
        elif phase_key == "active":
            from .scanners import active_checks
            res, err, timed_out, elapsed = _run_phase("Active", active_checks.run_active_checks, PHASE_TIMEOUTS["active"], domain, crawled, auth_headers)
            if not err and isinstance(res, dict):
                data["active"] = res
                new_findings = res.get("findings", []) if isinstance(res.get("findings"), list) else []
        elif phase_key == "deep":
            from .scanners import deep_checks
            res, err, timed_out, elapsed = _run_phase("Deep", deep_checks.run_deep_checks, PHASE_TIMEOUTS["deep"], domain, crawled, auth_headers)
            if not err and isinstance(res, dict):
                new_findings = res.get("findings", []) if isinstance(res.get("findings"), list) else []
        elif phase_key == "takeover":
            from .scanners import takeover
            res, err, timed_out, elapsed = _run_phase("Takeover", takeover.run_takeover_scan, PHASE_TIMEOUTS["takeover"], domain, crawled, subdomains_list, auth_headers)
            if not err and isinstance(res, dict):
                new_findings = res.get("findings", []) if isinstance(res.get("findings"), list) else []
        elif phase_key == "github":
            from .scanners import github_scan
            if github_user:
                res, err, timed_out, elapsed = _run_phase("GitHub", github_scan.run_github_scan, PHASE_TIMEOUTS["github"], github_user.strip(), opts.get("github_token", "") or "")
                if not err and isinstance(res, dict):
                    data["github"] = res
                    new_findings = res.get("findings", []) if isinstance(res.get("findings"), list) else []
    except Exception as e:
        err = e
    if err:
        detail = str(err)
        new_findings = [{"id": f"{phase_key}-retry-error", "title": f"{phase_key} retry failed", "severity": "low",
                        "category": phase_key, "detail": detail, "fix": "Try again later.",
                        "phase": PHASE_FINDING_PHASE[phase_key], "phase_key": phase_key, "error": True}]
    fp = PHASE_FINDING_PHASE[phase_key]
    for f in new_findings:
        f.setdefault("phase", fp)
        f.setdefault("phase_key", phase_key)
    kept = [f for f in (data.get("findings") or []) if not _matches_phase(f, phase_key, fp)]
    merged = kept + new_findings
    seen = set()
    unique = []
    for f in merged:
        if f.get("id") in seen:
            continue
        seen.add(f.get("id"))
        unique.append(f)
    unique.sort(key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(x.get("severity"), 9))
    data["findings"] = unique

    # Keep skipped-phase and timing data in sync with the retried phase.
    timing_label = PHASE_TIMING_LABEL[phase_key]
    skipped = list(data.get("skipped_phases") or [])
    if err or timed_out:
        _skip(skipped, timing_label)
    else:
        skipped = [item for item in skipped if item != timing_label]
    data["skipped_phases"] = skipped

    timings = dict(data.get("phase_timings") or {})
    if elapsed:
        timings[timing_label] = round(elapsed, 2)
    data["phase_timings"] = timings

    counts = {}
    for f in unique:
        counts[f.get("severity")] = counts.get(f.get("severity"), 0) + 1
    risk = min(100, sum({"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}.get(f.get("severity"), 0) for f in unique))
    data.setdefault("report", {})
    data["report"]["counts"] = counts
    data["report"]["total"] = len(unique)
    data["report"]["risk_score"] = risk
    data["report"]["skipped_phases"] = skipped
    data["report"]["phase_timings"] = timings
    import json
    row.result_json = json.dumps(data)
    db.commit()
    return {"ok": True, "phase": phase_key, "finding_count": len(unique), "timed_out": bool(timed_out)}
