import json
import traceback
from datetime import datetime

from fastapi import FastAPI, HTTPException, Depends, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from .config import settings
from .db import SessionLocal, init_db
from .schemas import ScanRequest, ScanResult, ScanStatus, ScanSummary
from .scan_runner import run_scan, load_scan, list_scans
from .models import Scan

app = FastAPI(title="Vantage", version="0.2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@app.on_event("startup")
def on_startup():
    init_db()


@app.get("/api/health")
def health():
    return {"status": "ok"}


def _execute_scan(scan_id: int, domain: str, confirmed: bool, github_user, options):
    db = SessionLocal()
    try:
        row = db.get(Scan, scan_id)
        if not row:
            return
        row.status = "running"
        row.phase = "Starting"
        db.commit()

        def progress(phase):
            try:
                row.phase = phase
                db.commit()
            except Exception:
                pass

        result = run_scan(domain, confirmed, github_user, options, progress_cb=progress)
        row.status = "done"
        row.phase = "Done"
        row.result_json = result.model_dump_json()
        if not row.options_json and options:
            try:
                row.options_json = json.dumps({k: v for k, v in (options or {}).items() if k not in ("auth_cookie", "auth_header")})
            except Exception:
                pass
        db.commit()
    except ValueError as e:
        traceback.print_exc()
        row.status = "error"
        row.phase = f"Error: {e}"
        row.result_json = json.dumps({"error": str(e), "domain": domain, "findings": []})
        db.commit()
    except Exception as e:
        traceback.print_exc()
        row.status = "error"
        row.phase = f"Error: {e}"
        row.result_json = json.dumps({"error": str(e), "domain": domain, "findings": []})
        db.commit()
    finally:
        db.close()


@app.post("/api/scan")
def create_scan(req: ScanRequest, bg: BackgroundTasks, db: Session = Depends(get_db)):
    # Validate consent up front so bad requests fail immediately.
    from .consent import check_consent
    try:
        host = check_consent(req.domain, req.confirmed)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    github_user = req.github_user
    if req.options and req.options.github_user:
        github_user = req.options.github_user

    row = Scan(domain=host, status="running", phase="Queued", result_json="{}")
    try:
        if req.options:
            row.options_json = json.dumps(req.options.model_dump())
    except Exception:
        pass
    db.add(row)
    db.commit()
    db.refresh(row)
    scan_id = row.id

    opts = req.options.model_dump() if req.options else None
    bg.add_task(_execute_scan, scan_id, host, req.confirmed, github_user, opts)
    return {"id": scan_id, "domain": host, "status": "running", "phase": "Queued",
            "created_at": row.created_at.isoformat()}


@app.get("/api/scans")
def get_scans(db: Session = Depends(get_db)):
    return list_scans(db)


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: int, db: Session = Depends(get_db)):
    row = db.get(Scan, scan_id)
    if not row:
        raise HTTPException(status_code=404, detail="Scan not found")
    db.delete(row)
    db.commit()
    return {"ok": True}

@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    row = db.get(Scan, scan_id)
    if not row:
        raise HTTPException(status_code=404, detail="Scan not found")
    if row.status != "done":
        return {"id": row.id, "domain": row.domain, "status": row.status,
                "phase": row.phase, "created_at": row.created_at.isoformat(),
                "findings": [], "dns": {}, "subdomains": [], "tls": {},
                "headers": {}, "ports": [], "github": {}, "recon": {},
                "webconfig": {}, "active": {}, "report": {}}
    data = load_scan(db, scan_id)
    if not data:
        raise HTTPException(status_code=404, detail="Scan not found")
    data["status"] = row.status
    data["phase"] = row.phase
    if data.get("options") is None and getattr(row, "options_json", None):
        try:
            data["options"] = json.loads(row.options_json)
        except Exception:
            pass
    return data



@app.get("/api/scans/{scan_id}/diff/{other_id}")
def diff_scans(scan_id: int, other_id: int, db: Session = Depends(get_db)):
    target = load_scan(db, scan_id)
    base = load_scan(db, other_id)
    if not target or not base:
        raise HTTPException(status_code=404, detail="Scan not found")
    if target.get("domain") != base.get("domain"):
        raise HTTPException(status_code=400, detail="Scans must be for the same domain")
    base_ids = {f.get("id") for f in (base.get("findings") or [])}
    target_ids = {f.get("id") for f in (target.get("findings") or [])}
    by_id_base = {f.get("id"): f for f in (base.get("findings") or [])}
    by_id_target = {f.get("id"): f for f in (target.get("findings") or [])}
    new = [by_id_target[i] for i in target_ids - base_ids]
    fixed = [by_id_base[i] for i in base_ids - target_ids]
    unchanged = [by_id_target[i] for i in (target_ids & base_ids)]
    return {
        "base_id": other_id,
        "target_id": scan_id,
        "domain": target.get("domain"),
        "new": new,
        "fixed": fixed,
        "unchanged": unchanged,
        "counts": {"new": len(new), "fixed": len(fixed), "unchanged": len(unchanged)},
    }


@app.get("/api/scans/{scan_id}/export")
def export_scan(scan_id: int, format: str = "md", db: Session = Depends(get_db)):
    row = db.get(Scan, scan_id)
    if not row:
        raise HTTPException(status_code=404, detail="Scan not found")
    data = load_scan(db, scan_id) if row.status == "done" else None
    if not data:
        raise HTTPException(status_code=404, detail="Scan not ready")
    if format == "json":
        from fastapi.responses import JSONResponse
        return JSONResponse(content=data)
    if format == "html":
        from fastapi.responses import HTMLResponse
        html = _to_html(data)
        return HTMLResponse(html, headers={"Content-Disposition": f"attachment; filename=vantage-{scan_id}.html"})
    # markdown
    from fastapi.responses import PlainTextResponse
    md = _to_markdown(data)
    return PlainTextResponse(md, media_type="text/markdown",
                            headers={"Content-Disposition": f"attachment; filename=vantage-{scan_id}.md"})


def _to_markdown(data: dict) -> str:
    lines = []
    lines.append(f"# Vantage scan report")
    lines.append("")
    lines.append(f"Domain: {data.get('domain')}")
    lines.append(f"Scanned: {data.get('created_at')}")
    lines.append("")
    findings = data.get("findings", [])
    counts = {}
    for f in findings:
        counts[f.get("severity")] = counts.get(f.get("severity"), 0) + 1
    lines.append("## Summary")
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(f"- {sev}: {counts.get(sev, 0)}")
    lines.append(f"- total: {len(findings)}")
    lines.append("")
    # group by phase
    phases = {}
    for f in findings:
        phases.setdefault(f.get("phase") or "Other", []).append(f)
    for phase, fs in phases.items():
        lines.append(f"## {phase}")
        for f in fs:
            lines.append(f"### {f.get('title')} ({f.get('severity')})")
            lines.append(f"- Category: {f.get('category')}")
            if f.get("owasp"):
                lines.append(f"- OWASP: {f.get('owasp')}")
            if f.get("url"):
                lines.append(f"- URL: {f.get('url')}")
            if f.get("parameter"):
                lines.append(f"- Parameter: {f.get('parameter')}")
            if f.get("evidence"):
                lines.append(f"- Evidence: {f.get('evidence')}")
            lines.append(f"- Detail: {f.get('detail')}")
            lines.append(f"- Fix: {f.get('fix')}")
            if f.get("risk"):
                lines.append(f"- Risk: {f.get('risk')}")
            if f.get("confidence") is not None:
                lines.append(f"- Confidence: {f.get('confidence')}")
            lines.append("")
    return "\n".join(lines)


def _to_html(data: dict) -> str:
    findings = data.get("findings", [])
    counts = {}
    for f in findings:
        counts[f.get("severity")] = counts.get(f.get("severity"), 0) + 1
    rows = ""
    for f in findings:
        rows += f"<tr><td>{f.get('severity','')}</td><td>{f.get('phase','')}</td><td>{f.get('title','')}</td><td>{f.get('category','')}</td><td>{f.get('owasp','') or ''}</td><td>{f.get('url','') or ''}</td><td>{f.get('parameter','') or ''}</td><td>{f.get('evidence','') or ''}</td><td>{f.get('detail','')}</td><td>{f.get('fix','')}</td><td>{f.get('risk','') or ''}</td><td>{f.get('confidence','') if f.get('confidence') is not None else ''}</td></tr>"
    phases = {}
    for f in findings:
        phases.setdefault(f.get("phase") or "Other", []).append(f)
    phase_sections = ""
    for ph, fs in phases.items():
        phase_sections += f"<h2>{ph}</h2><ul>" + "".join(f"<li><b>{f.get('title')}</b> ({f.get('severity')}) - {f.get('fix')}</li>" for f in fs) + "</ul>"
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Vantage report</title>
<style>body{{font-family:system-ui,sans-serif;margin:24px;color:#111}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:6px;font-size:12px;vertical-align:top}}th{{background:#eee}}h1{{color:#2a8a94}}</style>
</head><body>
<h1>Vantage scan report</h1>
<p>Domain: {data.get('domain')}<br>Scanned: {data.get('created_at')}</p>
<h2>Summary</h2>
<ul>{''.join(f"<li>{s}: {counts.get(s,0)}</li>" for s in ('critical','high','medium','low','info'))}<li>total: {len(findings)}</li></ul>
{phase_sections}
<h2>All findings</h2>
<table><thead><tr><th>Severity</th><th>Phase</th><th>Title</th><th>Category</th><th>OWASP</th><th>URL</th><th>Param</th><th>Evidence</th><th>Detail</th><th>Fix</th></tr></thead><tbody>{rows}</tbody></table>
</body></html>"""
