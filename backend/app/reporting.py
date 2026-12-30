"""Report helpers for Vantage scans."""

TOOL_VERSION = "0.3.0"


def risk_score(data: dict) -> int:
    findings = data.get("findings", []) or []
    weights = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}
    return min(100, sum(weights.get(f.get("severity"), 0) for f in findings))


def scope_line(data: dict) -> str:
    return ("Scope: " + str(data.get("domain")) + " | Scanned: " + str(data.get("created_at"))
            + " | Tool: Vantage " + TOOL_VERSION)


def to_markdown(data: dict) -> str:
    findings = data.get("findings", []) or []
    counts = {}
    for f in findings:
        counts[f.get("severity")] = counts.get(f.get("severity"), 0) + 1
    risk = risk_score(data)
    fix_first = [f for f in findings if f.get("severity") in ("critical", "high")][:8]
    lines = []
    lines.append("# Vantage scan report")
    lines.append("")
    lines.append(scope_line(data))
    lines.append("")
    lines.append("## Risk score")
    lines.append(f"{risk}/100")
    lines.append("")
    lines.append("## Summary")
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(f"- {sev}: {counts.get(sev, 0)}")
    lines.append(f"- total: {len(findings)}")
    lines.append("")
    lines.append("## Fix first")
    if fix_first:
        for f in fix_first:
            lines.append(f"- [{f.get('severity')}] {f.get('title')}")
    else:
        lines.append("- No high priority findings.")
    lines.append("")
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


def to_html(data: dict) -> str:
    findings = data.get("findings", []) or []
    counts = {}
    for f in findings:
        counts[f.get("severity")] = counts.get(f.get("severity"), 0) + 1
    risk = risk_score(data)
    fix_first = [f for f in findings if f.get("severity") in ("critical", "high")][:8]
    rows = ""
    for f in findings:
        rows += ("<tr><td>" + str(f.get("severity", "")) + "</td><td>" + str(f.get("phase", "")) + "</td><td>"
                 + str(f.get("title", "")) + "</td><td>" + str(f.get("category", "")) + "</td><td>"
                 + str(f.get("url") or "") + "</td><td>" + str(f.get("parameter") or "") + "</td><td>"
                 + str(f.get("evidence") or "") + "</td><td>" + str(f.get("detail", "")) + "</td><td>"
                 + str(f.get("fix", "")) + "</td><td>" + str(f.get("risk") or "") + "</td><td>"
                 + str(f.get("confidence") if f.get("confidence") is not None else "") + "</td></tr>")
    ff = "".join(f"<li><b>{f.get('title')}</b> ({f.get('severity')})</li>" for f in fix_first) or "<li>None</li>"
    phases = {}
    for f in findings:
        phases.setdefault(f.get("phase") or "Other", []).append(f)
    phase_sections = ""
    for ph, fs in phases.items():
        phase_sections += f"<h2>{ph}</h2><ul>" + "".join(
            f"<li><b>{f.get('title')}</b> ({f.get('severity')}) - {f.get('fix')}</li>" for f in fs) + "</ul>"
    html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vantage scan report</title>
<style>
body {{ font-family: system-ui, -apple-system, sans-serif; margin: 16px; color: #111; background: #fff; }}
h1 {{ color: #1f7a7a; }}
table {{ border-collapse: collapse; width: 100%; font-size: 12px; }}
td, th {{ border: 1px solid #ccc; padding: 6px; vertical-align: top; word-break: break-word; }}
th {{ background: #eee; }}
@media (max-width: 600px) {{ table {{ font-size: 11px; }} }}
</style>
</head>
<body>
<h1>Vantage scan report</h1>
<p>{scope_line(data)}</p>
<h2>Risk score</h2>
<p>{risk}/100</p>
<h2>Summary</h2>
<ul>{''.join(f"<li>{s}: {counts.get(s,0)}</li>" for s in ('critical','high','medium','low','info'))}<li>total: {len(findings)}</li></ul>
<h2>Fix first</h2>
<ul>{ff}</ul>
{phase_sections}
<h2>All findings</h2>
<table><thead><tr><th>Severity</th><th>Phase</th><th>Title</th><th>Category</th><th>URL</th><th>Param</th><th>Evidence</th><th>Detail</th><th>Fix</th><th>Risk</th><th>Confidence</th></tr></thead><tbody>{rows}</tbody></table>
</body></html>"""
    return html
