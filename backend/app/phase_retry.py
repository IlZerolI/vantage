"""Retry a single scan phase for an existing scan."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .db import SessionLocal
from .models import Scan

router = APIRouter()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


PHASE_FINDING_PHASE = {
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
    try:
        if phase_key == "recon":
            from .scanners import recon
            res = recon.run_recon_scan(domain)
            new_findings = res.get("findings", []) if isinstance(res, dict) else []
        elif phase_key == "tls":
            from .scanners import tls_scan
            res = tls_scan.run_tls_scan(domain)
            new_findings = res.get("findings", []) if isinstance(res, dict) else []
        elif phase_key == "webconfig":
            from .scanners import webconfig
            res = webconfig.run_webconfig_scan(domain)
            new_findings = res.get("findings", []) if isinstance(res, dict) else []
        elif phase_key == "active":
            from .scanners import active_checks
            res = active_checks.run_active_checks(domain, crawled, auth_headers)
            new_findings = res.get("findings", []) if isinstance(res, dict) else []
        elif phase_key == "deep":
            from .scanners import deep_checks
            res = deep_checks.run_deep_checks(domain, crawled, auth_headers)
            new_findings = res.get("findings", []) if isinstance(res, dict) else []
        elif phase_key == "takeover":
            from .scanners import takeover
            res = takeover.run_takeover_scan(domain, crawled, subdomains_list, auth_headers)
            new_findings = res.get("findings", []) if isinstance(res, dict) else []
        elif phase_key == "github":
            from .scanners import github_scan
            if github_user:
                res = github_scan.run_github_scan(github_user.strip(), opts.get("github_token", "") or "")
                new_findings = res.get("findings", []) if isinstance(res, dict) else []
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    fp = PHASE_FINDING_PHASE[phase_key]
    for f in new_findings:
        f.setdefault("phase", fp)
    kept = [f for f in (data.get("findings") or []) if f.get("phase") != fp]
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
    counts = {}
    for f in unique:
        counts[f.get("severity")] = counts.get(f.get("severity"), 0) + 1
    risk = min(100, sum({"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}.get(f.get("severity"), 0) for f in unique))
    data.setdefault("report", {})
    data["report"]["counts"] = counts
    data["report"]["total"] = len(unique)
    data["report"]["risk_score"] = risk
    import json
    row.result_json = json.dumps(data)
    db.commit()
    return {"ok": True, "phase": phase_key, "finding_count": len(unique)}
