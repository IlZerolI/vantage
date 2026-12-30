"""Orchestrate all scans for a domain."""

import json
import threading
import time
from datetime import datetime

from sqlalchemy.orm import Session

from .consent import check_consent
from .scanners import dns_scan, subdomains, tls_scan, headers_scan, ports_scan, github_scan
from .scanners import recon, webconfig, active_checks, crawler, deep_checks, takeover
from .models import Scan
from .schemas import ScanResult

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
RISK_WEIGHT = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}


def _safe(label: str, fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs), None
    except Exception as e:
        return None, f"{label} check failed: {e}"


def _tag(findings, phase):
    for f in findings or []:
        f.setdefault("phase", phase)
    return findings


def _run_phase(label, fn, timeout, *args, **kwargs):
    """Run a phase in a worker thread with a hard timeout."""
    box = {}

    def worker():
        try:
            box["result"] = fn(*args, **kwargs)
        except Exception as e:
            box["error"] = e

    thread = threading.Thread(target=worker, daemon=True)
    start = time.monotonic()
    thread.start()
    thread.join(timeout)
    elapsed = round(time.monotonic() - start, 2)
    if thread.is_alive():
        return None, f"{label} timed out after {timeout}s and was skipped.", True, elapsed
    if "error" in box:
        return None, f"{label} check failed: {box['error']}", False, elapsed
    return box.get("result"), None, False, elapsed


def run_scan(domain: str, confirmed: bool, github_user: str = None,
             options: dict = None, progress_cb=None) -> ScanResult:
    host = check_consent(domain, confirmed)
    opts = options or {}
    phases = opts.get("phases") or ["recon", "tls", "webconfig", "active", "deep", "takeover", "github"]
    deep_port = bool(opts.get("deep_port_scan", False))
    if opts.get("github_user"):
        github_user = opts.get("github_user")

    def progress(p):
        if progress_cb:
            try:
                progress_cb(p)
            except Exception:
                pass

    findings = []
    dns = {}
    subs = {"subdomains": [], "findings": []}
    tls = {}
    headers = {}
    ports = {"ports": [], "findings": []}
    github = {"username": None, "repos": [], "exposed_files": [], "findings": []}
    recon_res = {}
    webconfig_res = {}
    active_res = {}
    deep_res = {}
    takeover_res = {}
    crawled = {}

    started = time.monotonic()
    timings = {}
    skipped = []

    # DNS
    progress("DNS and subdomains")
    res, err, timed_out, elapsed = _run_phase("DNS", dns_scan.run_dns_scan, 45, host)
    timings["DNS and subdomains"] = elapsed
    if err:
        dns = {"findings": [{"id": "dns-error", "title": "DNS check failed", "severity": "medium",
                             "category": "DNS", "detail": err, "fix": "Try again later.", "phase": "Reconnaissance"}]}
        if timed_out:
            skipped.append("DNS and subdomains")
            dns["findings"][0]["id"] = "dns-timeout"
            dns["findings"][0]["title"] = "DNS check skipped (timeout)"
    else:
        dns = res or {}
    dns_findings = dns.get("findings", []) if isinstance(dns, dict) else []
    _tag(dns_findings, "Reconnaissance")
    findings.extend(dns_findings)

    # Subdomains
    res, err, timed_out, elapsed = _run_phase("Subdomains", subdomains.run_subdomain_scan, 45, host)
    timings["Subdomains"] = elapsed
    if err:
        subs = {"subdomains": [], "findings": [{"id": "subdomains-error", "title": "Subdomain check failed",
                                                "severity": "low", "category": "Subdomains", "detail": err,
                                                "fix": "Try again later.", "phase": "Reconnaissance"}]}
        if timed_out:
            skipped.append("Subdomains")
            subs["findings"][0]["id"] = "subdomains-timeout"
            subs["findings"][0]["title"] = "Subdomain check skipped (timeout)"
    else:
        subs = res or subs
    sub_findings = subs.get("findings", []) if isinstance(subs, dict) else []
    _tag(sub_findings, "Reconnaissance")
    findings.extend(sub_findings)

    # IP for ports
    ip = None
    if isinstance(dns, dict) and dns.get("A"):
        try:
            ip = dns["A"][0].strip().rstrip(".")
        except Exception:
            ip = None

    # Build auth headers (never persisted).
    auth_headers = {}
    if opts.get("auth_cookie"):
        auth_headers["Cookie"] = opts.get("auth_cookie")
    if opts.get("auth_header"):
        auth_headers["Authorization"] = opts.get("auth_header")

    # Crawl (bounded) before active checks.
    progress("Crawling")
    crawl_start = time.monotonic()
    try:
        crawled = crawler.crawl(host, auth_headers=auth_headers)
    except Exception as e:
        crawled = {"error": str(e), "pages": [], "urls": [], "forms": [], "param_names": []}
    timings["Crawling"] = round(time.monotonic() - crawl_start, 2)

    # Recon phase (tech, robots, sitemap, paths)
    if "recon" in phases:
        progress("Recon and fingerprinting")
        res, err, timed_out, elapsed = _run_phase("Recon", recon.run_recon_scan, 30, host)
        timings["Recon and fingerprinting"] = elapsed
        if err:
            recon_res = {"findings": [{"id": "recon-error", "title": "Recon check failed", "severity": "low",
                                       "category": "Recon", "detail": err, "fix": "Try again later.", "phase": "Reconnaissance"}]}
            if timed_out:
                skipped.append("Recon and fingerprinting")
                recon_res["findings"][0]["id"] = "recon-timeout"
                recon_res["findings"][0]["title"] = "Recon check skipped (timeout)"
        else:
            recon_res = res or {}
        rf = recon_res.get("findings", []) if isinstance(recon_res, dict) else []
        _tag(rf, "Reconnaissance")
        findings.extend(rf)

    # Ports
    progress("Port scan")
    port_timeout = 180 if deep_port else 90
    res, err, timed_out, elapsed = _run_phase("Ports", ports_scan.run_ports_scan, port_timeout, host, ip, deep_port, None)
    timings["Port scan"] = elapsed
    if err:
        ports = {"ports": [], "findings": [{"id": "ports-error", "title": "Port check failed",
                                            "severity": "low", "category": "Ports", "detail": err,
                                            "fix": "Try again later.", "phase": "Reconnaissance"}]}
        if timed_out:
            skipped.append("Port scan")
            ports["findings"][0]["id"] = "ports-timeout"
            ports["findings"][0]["title"] = "Port scan skipped (timeout)"
    else:
        ports = res or ports
    pf = ports.get("findings", []) if isinstance(ports, dict) else []
    _tag(pf, "Reconnaissance")
    findings.extend(pf)

    # TLS
    if "tls" in phases:
        progress("TLS audit")
        res, err, timed_out, elapsed = _run_phase("TLS", tls_scan.run_tls_scan, 20, host)
        timings["TLS audit"] = elapsed
        if err:
            tls = {"findings": [{"id": "tls-error", "title": "TLS check failed", "severity": "medium",
                                 "category": "TLS", "detail": err, "fix": "Try again later.", "phase": "TLS audit"}]}
            if timed_out:
                skipped.append("TLS audit")
                tls["findings"][0]["id"] = "tls-timeout"
                tls["findings"][0]["title"] = "TLS check skipped (timeout)"
        else:
            tls = res or {}
        tf = tls.get("findings", []) if isinstance(tls, dict) else []
        _tag(tf, "TLS audit")
        findings.extend(tf)

    # Headers (basic)
    progress("Web configuration")
    res, err, timed_out, elapsed = _run_phase("Headers", headers_scan.run_headers_scan, 20, host)
    timings["Web configuration"] = elapsed
    if err:
        headers = {"findings": [{"id": "headers-error", "title": "Headers check failed", "severity": "medium",
                                 "category": "Headers", "detail": err, "fix": "Try again later.", "phase": "Web configuration"}]}
        if timed_out:
            skipped.append("Web configuration")
            headers["findings"][0]["id"] = "headers-timeout"
            headers["findings"][0]["title"] = "Headers check skipped (timeout)"
    else:
        headers = res or {}
    hf = headers.get("findings", []) if isinstance(headers, dict) else []
    _tag(hf, "Web configuration")
    findings.extend(hf)

    # WebConfig
    if "webconfig" in phases:
        res, err, timed_out, elapsed = _run_phase("WebConfig", webconfig.run_webconfig_scan, 30, host)
        timings["Web configuration"] = timings.get("Web configuration", 0) + elapsed
        if err:
            webconfig_res = {"findings": [{"id": "webconfig-error", "title": "Web config check failed", "severity": "low",
                                           "category": "WebConfig", "detail": err, "fix": "Try again later.", "phase": "Web configuration"}]}
            if timed_out:
                skipped.append("Web configuration")
                webconfig_res["findings"][0]["id"] = "webconfig-timeout"
                webconfig_res["findings"][0]["title"] = "Web config check skipped (timeout)"
        else:
            webconfig_res = res or {}
        wf = webconfig_res.get("findings", []) if isinstance(webconfig_res, dict) else []
        _tag(wf, "Web configuration")
        findings.extend(wf)

    # Active checks
    if "active" in phases:
        progress("Active web checks")
        res, err, timed_out, elapsed = _run_phase("Active", active_checks.run_active_checks, 45, host, crawled, auth_headers)
        timings["Active web checks"] = elapsed
        if err:
            active_res = {"findings": [{"id": "active-error", "title": "Active checks failed", "severity": "low",
                                        "category": "Active", "detail": err, "fix": "Try again later.", "phase": "Active checks"}]}
            if timed_out:
                skipped.append("Active web checks")
                active_res["findings"][0]["id"] = "active-timeout"
                active_res["findings"][0]["title"] = "Active checks skipped (timeout)"
        else:
            active_res = res or {}
        af = active_res.get("findings", []) if isinstance(active_res, dict) else []
        _tag(af, "Active checks")
        findings.extend(af)

    # Deep checks
    deep_res = {}
    if "deep" in phases:
        progress("Deep checks")
        res, err, timed_out, elapsed = _run_phase("Deep", deep_checks.run_deep_checks, 60, host, crawled, auth_headers)
        timings["Deep checks"] = elapsed
        if err:
            deep_res = {"findings": [{"id": "deep-error", "title": "Deep checks failed", "severity": "low",
                                      "category": "Deep", "detail": err, "fix": "Try again later.", "phase": "Deep checks"}]}
            if timed_out:
                skipped.append("Deep checks")
                deep_res["findings"][0]["id"] = "deep-timeout"
                deep_res["findings"][0]["title"] = "Deep checks skipped (timeout)"
        else:
            deep_res = res or {}
        df = deep_res.get("findings", []) if isinstance(deep_res, dict) else []
        _tag(df, "Deep checks")
        findings.extend(df)

    # Subdomain takeover checks
    takeover_res = {}
    if "takeover" in phases:
        progress("Subdomain takeover checks")
        res, err, timed_out, elapsed = _run_phase("Takeover", takeover.run_takeover_scan, 45, host, crawled,
                                                 subs.get("subdomains", []) if isinstance(subs, dict) else [], auth_headers)
        timings["Subdomain takeover"] = elapsed
        if err:
            takeover_res = {"findings": [{"id": "takeover-error", "title": "Takeover check failed", "severity": "low",
                                          "category": "Subdomain takeover", "detail": err, "fix": "Try again later.", "phase": "Subdomain takeover"}]}
            if timed_out:
                skipped.append("Subdomain takeover")
                takeover_res["findings"][0]["id"] = "takeover-timeout"
                takeover_res["findings"][0]["title"] = "Takeover check skipped (timeout)"
        else:
            takeover_res = res or {}
        tf = takeover_res.get("findings", []) if isinstance(takeover_res, dict) else []
        _tag(tf, "Subdomain takeover")
        findings.extend(tf)

    # GitHub
    if "github" in phases and github_user:
        progress("GitHub exposure")
        res, err, timed_out, elapsed = _run_phase("GitHub", github_scan.run_github_scan, 30, github_user.strip(),
                                                 opts.get("github_token", "") or "")
        timings["Exposure"] = elapsed
        if err:
            github = {"username": github_user, "repos": [], "exposed_files": [],
                      "findings": [{"id": "github-error", "title": "GitHub check failed", "severity": "low",
                                    "category": "GitHub", "detail": err, "fix": "Try again later.", "phase": "Exposure"}]}
            if timed_out:
                skipped.append("Exposure")
                github["findings"][0]["id"] = "github-timeout"
                github["findings"][0]["title"] = "GitHub check skipped (timeout)"
        else:
            github = res or github
    else:
        github = {"username": github_user, "repos": [], "exposed_files": [], "findings": []}
    gf = github.get("findings", []) if isinstance(github, dict) else []
    _tag(gf, "Exposure")
    findings.extend(gf)

    # Enrich findings with risk explanation, confidence and error flag.
    RISK_BY_SEV = {
        "critical": "Critical issue: attackers can likely take control or steal data. Fix immediately.",
        "high": "High risk: a real attacker could exploit this. Fix soon.",
        "medium": "Medium risk: raises the chance of a successful attack. Plan a fix.",
        "low": "Low risk: minor weakness. Fix when convenient.",
        "info": "Informational: not a weakness by itself.",
    }
    for f in findings:
        if f.get("risk") is None:
            f["risk"] = RISK_BY_SEV.get(f.get("severity"), "Review this finding.")
        if f.get("confidence") is None:
            f["confidence"] = 0.7
        if f.get("evidence") is None:
            f["evidence"] = (f.get("detail") or "")[:200]
        if f.get("error") is None:
            f["error"] = str(f.get("id", "")).endswith("-error") or str(f.get("id", "")).endswith("-timeout")

    # de-dupe findings by id
    seen = set()
    unique = []
    for f in findings:
        if f.get("id") in seen:
            continue
        seen.add(f.get("id"))
        unique.append(f)
    unique.sort(key=lambda x: SEVERITY_ORDER.get(x.get("severity"), 9))

    progress("Storing results")
    created = datetime.utcnow()
    duration = round(time.monotonic() - started, 2)
    result = ScanResult(
        domain=host,
        created_at=created.isoformat(),
        status="done",
        findings=unique,
        dns=dns if isinstance(dns, dict) else {},
        subdomains=subs.get("subdomains", []) if isinstance(subs, dict) else [],
        tls=tls if isinstance(tls, dict) else {},
        headers=headers if isinstance(headers, dict) else {},
        ports=ports.get("ports", []) if isinstance(ports, dict) else [],
        github=github if isinstance(github, dict) else {},
        recon=recon_res if isinstance(recon_res, dict) else {},
        webconfig=webconfig_res if isinstance(webconfig_res, dict) else {},
        active=active_res if isinstance(active_res, dict) else {},
        crawled=crawled if isinstance(crawled, dict) else {},
        report={},
        options={k: v for k, v in (opts or {}).items() if k not in ("auth_cookie", "auth_header")},
        duration_seconds=duration,
        phase_timings=timings,
        skipped_phases=skipped,
    )

    # Build report summary.
    counts = {}
    for f in unique:
        counts[f.get("severity")] = counts.get(f.get("severity"), 0) + 1
    risk_score = min(100, sum(RISK_WEIGHT.get(f.get("severity"), 0) for f in unique))
    result.report = {"counts": counts, "total": len(unique), "risk_score": risk_score,
                     "duration_seconds": duration, "phase_timings": timings,
                     "skipped_phases": skipped}

    return result


def load_scan(db, scan_id: int):
    row = db.get(Scan, scan_id)
    if not row:
        return None
    import json as _json
    data = _json.loads(row.result_json)
    data["id"] = row.id
    data["created_at"] = row.created_at.isoformat()
    data["status"] = row.status
    data["phase"] = row.phase
    if data.get("options") is None and getattr(row, "options_json", None):
        try:
            data["options"] = _json.loads(row.options_json)
        except Exception:
            pass
    return data


def list_scans(db):
    rows = db.query(Scan).order_by(Scan.created_at.desc()).all()
    out = []
    for r in rows:
        import json as _json
        try:
            data = _json.loads(r.result_json)
        except Exception:
            data = {}
        findings = data.get("findings", [])
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in findings:
            if f.get("severity") in counts:
                counts[f.get("severity")] += 1
        out.append({
            "id": r.id,
            "domain": r.domain,
            "created_at": r.created_at.isoformat(),
            "status": r.status,
            "phase": r.phase,
            "finding_count": len(findings),
            "critical": counts["critical"],
            "high": counts["high"],
            "medium": counts["medium"],
            "low": counts["low"],
            "risk_score": (data.get("report") or {}).get("risk_score"),
            "duration_seconds": data.get("duration_seconds"),
        })
    return out
