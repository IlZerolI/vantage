"""Write a proof bundle for a run."""

import json
from pathlib import Path


def write_bundle(out_dir, scope, findings, report_md, run_log, evidence_files=None):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "scope.json").write_text(json.dumps(scope, indent=2, default=str), encoding="utf-8")
    (out / "findings.json").write_text(json.dumps(findings, indent=2, default=str), encoding="utf-8")
    (out / "report.md").write_text(report_md, encoding="utf-8")
    (out / "run.log").write_text(run_log, encoding="utf-8")
    ev = out / "evidence"
    ev.mkdir(exist_ok=True)
    for src in (evidence_files or []):
        p = Path(src)
        if p.is_file():
            (ev / p.name).write_bytes(p.read_bytes())
    return out
