"""Public GitHub exposure check (no auth required; optional token)."""

import os
import httpx

SENSITIVE_NAMES = {".env", ".env.local", "id_rsa", "id_dsa", ".pem", "credentials.json",
                   "secrets.yml", "secrets.yaml", "config.json"}


def run_github_scan(username: str, token: str = "") -> dict:
    result = {"username": username, "repos": [], "exposed_files": [], "findings": []}
    findings = []
    if not username:
        return {"username": None, "repos": [], "exposed_files": [], "findings": []}
    headers = {"Accept": "application/vnd.github+json"}
    if not token:
        token = os.getenv("GITHUB_TOKEN", "")
    try:
        from ..config import settings
        if not token:
            token = settings.github_token
    except Exception:
        pass
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        with httpx.Client(timeout=20, headers=headers) as c:
            r = c.get(f"https://api.github.com/users/{username}/repos?per_page=30&sort=updated")
            if r.status_code != 200:
                findings.append({
                    "id": "github-user-not-found",
                    "title": "GitHub user or org not found",
                    "severity": "info",
                    "category": "GitHub",
                    "detail": f"GitHub returned {r.status_code} for {username}.",
                    "fix": "Check the username and try again.",
                })
                result["findings"] = findings
                return result
            repos = r.json()
            result["repos"] = [repo.get("name") for repo in repos if isinstance(repo, dict)]
            exposed = []
            for repo in repos[:15]:
                name = repo.get("name")
                if not name:
                    continue
                try:
                    rr = c.get(f"https://api.github.com/repos/{username}/{name}/contents/")
                    if rr.status_code != 200:
                        continue
                    items = rr.json()
                    if not isinstance(items, list):
                        continue
                    for it in items:
                        iname = (it.get("name") or "").lower()
                        if iname in SENSITIVE_NAMES or iname.endswith(".pem") or iname.endswith(".key"):
                            exposed.append(f"{name}/{it.get('name')}")
                except Exception:
                    continue
            result["exposed_files"] = exposed
            if exposed:
                findings.append({
                    "id": "github-exposed-secrets",
                    "title": "Possible secret files in public repositories",
                    "severity": "critical",
                    "category": "GitHub",
                    "detail": "Found files that may contain secrets: " + ", ".join(exposed[:10]),
                    "fix": "Remove these files from the repository history and rotate the secrets now.",
                })
            if len(result["repos"]) > 0:
                findings.append({
                    "id": "github-public-repos",
                    "title": "Public repositories visible",
                    "severity": "info",
                    "category": "GitHub",
                    "detail": f"{len(result['repos'])} public repositories found for {username}.",
                    "fix": "Review public repos for accidental data exposure.",
                })
    except Exception as e:
        findings.append({
            "id": "github-error",
            "title": "GitHub check failed",
            "severity": "low",
            "category": "GitHub",
            "detail": str(e),
            "fix": "Try again later or set GITHUB_TOKEN for higher rate limits.",
        })
    result["findings"] = findings
    return result
