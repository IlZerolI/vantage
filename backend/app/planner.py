"""Build a job list for an engagement."""

from typing import List, Dict, Any


def build_jobs(scope: dict, hosts: List[str]) -> List[Dict[str, Any]]:
    jobs = []
    checks = [c.strip().lower() for c in scope.get("allowed_checks", [])]
    intrusive = bool(scope.get("intrusive_checks", False))
    confirmed = bool(scope.get("confirmed_ownership", False))
    for host in hosts:
        for check in checks:
            jobs.append({
                "id": f"{host}:{check}",
                "host": host,
                "check": check,
                "intrusive": False,
                "allowed": True,
            })
    # Intrusive checks are only added if explicitly allowed and confirmed.
    if intrusive and confirmed:
        for host in hosts:
            for check in checks:
                if check.startswith("intrusive:"):
                    jobs.append({"id": f"{host}:{check}", "host": host, "check": check, "intrusive": True, "allowed": True})
    return jobs
