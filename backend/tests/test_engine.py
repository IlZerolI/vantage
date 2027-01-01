import tempfile, time, os
from app.scope import load_scope
from app.rate_limit import RateLimiter
from app.progress_store import ProgressStore
from app.engine import run_engagement
from app.bundle import write_bundle
from app.audit_log import AuditLog
import json


def _scope(tmp):
    data = {
        "target_hosts": ["example.com"],
        "allowed_ports": [80],
        "allowed_checks": ["headers"],
        "confirmation": "I own it",
        "expires_at": "2099-01-01T00:00:00Z",
        "intrusive_checks": False,
        "confirmed_ownership": False,
    }
    p = os.path.join(tmp, "scope.json")
    with open(p, "w") as f:
        json.dump(data, f)
    return load_scope(p)


def test_resumable_run():
    with tempfile.TemporaryDirectory() as d:
        scope = _scope(d)
        progress = ProgressStore(os.path.join(d, "progress.db"))
        # pre-mark job done
        progress.mark_started("example.com:headers", "e1")
        progress.mark_done("example.com:headers", {"done": True})
        calls = {"n": 0}
        def execute(job, scope):
            calls["n"] += 1
            return {"ran": True}
        rl = RateLimiter(per_host_interval=0, per_class_interval=0, global_concurrency=2)
        audit = AuditLog(os.path.join(d, "audit.log"))
        results = run_engagement(scope, ["example.com"], progress, rl, audit, execute, "e1")
        assert calls["n"] == 0
        assert results["example.com:headers"] == {"done": True}
        progress.close()


def test_rate_limit_caps():
    rl = RateLimiter(per_host_interval=0.2, per_class_interval=0, global_concurrency=2)
    start = time.monotonic()
    rl.acquire("h", "c")
    rl.release()
    rl.acquire("h", "c")
    rl.release()
    elapsed = time.monotonic() - start
    assert elapsed >= 0.15


def test_bundle_generation():
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "bundle")
        write_bundle(out, {"x": 1}, [{"id": "f1"}], "# report", "log line", [])
        assert os.path.exists(os.path.join(out, "findings.json"))
        assert os.path.exists(os.path.join(out, "report.md"))
        assert os.path.exists(os.path.join(out, "scope.json"))
        assert os.path.exists(os.path.join(out, "run.log"))
