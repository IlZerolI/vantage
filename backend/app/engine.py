"""Run an engagement with resumable jobs, rate limits and audit logging."""

import time
from typing import Callable, Dict, Any, List

from .scope import check_allowed
from .planner import build_jobs
from .rate_limit import RateLimiter
from .progress_store import ProgressStore
from .audit_log import AuditLog


def run_engagement(scope, hosts, progress: ProgressStore, rate_limiter: RateLimiter,
                   audit: AuditLog, execute: Callable[[Dict[str, Any], dict], Any],
                   engagement_id: str = "eng-1") -> Dict[str, Any]:
    jobs = build_jobs(scope, hosts)
    results = {}
    for job in jobs:
        if progress.is_done(job["id"]):
            results[job["id"]] = progress.load_result(job["id"])
            continue
        if not check_allowed(scope, job["check"], intrusive=job.get("intrusive", False)):
            results[job["id"]] = {"skipped": "not allowed by scope"}
            audit.log(job["host"], job["id"], "skipped")
            continue
        rate_limiter.acquire(job["host"], job["check"])
        try:
            progress.mark_started(job["id"], engagement_id)
            res = execute(job, scope)
            progress.mark_done(job["id"], res)
            audit.log(job["host"], job["id"], "done")
            results[job["id"]] = res
        finally:
            rate_limiter.release()
    return results
