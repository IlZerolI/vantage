"""Deeper but bounded pentest checks. Safe, non-destructive probes only."""
import httpx
from .utils import sleep

ADMIN_PATHS = ["/admin", "/wp-admin", "/wp-login.php", "/login", "/manager", "/dashboard", "/console", "/phpmyadmin", "/.env", "/.git/config"]
SENSITIVE = ["/.env", "/.git/config", "/.git/HEAD", "/config.php", "/wp-config.php", "/web.config", "/.htpasswd", "/backup.zip", "/dump.sql", "/server-status", "/actuator/env", "/swagger.json", "/openapi.json", "/api-docs", "/graphql"]

def _f(fid, title, sev, detail, fix, **kw):
    return {"id": fid, "title": title, "severity": sev, "category": "Deep", "detail": detail, "fix": fix,
            "phase": "Deep checks", "risk": {"critical":"Critical issue.","high":"High risk.","medium":"Medium risk.","low":"Low risk.","info":"Informational."}.get(sev,"Review."),
            "confidence": kw.pop("confidence", 0.6), "evidence": kw.pop("evidence", detail[:200]), "error": False, **kw}

def _get(c, m, u, **kw):
    try: return c.request(m, u, **kw)
    except Exception: return None

def run_deep_checks(domain, crawled=None, auth_headers=None):
    findings = []
    auth_headers = auth_headers or {}
    base = None
    for scheme in ("https", "http"):
        try:
            with httpx.Client(timeout=10, verify=False, follow_redirects=True) as c:
                r = c.get(f"{scheme}://{domain}/")
                if r is not None:
                    base = f"{scheme}://{domain}"; break
        except Exception:
            pass
    if not base:
        return {"findings": findings}
    budget = [50]
    try:
        with httpx.Client(timeout=12, verify=False, follow_redirects=True, headers=auth_headers) as c:
            for path in ADMIN_PATHS:
                if budget[0] <= 0: break
                budget[0] -= 1
                r = _get(c, "GET", base + path, follow_redirects=False)
                sleep(0.05)
                if r is not None and r.status_code in (200, 401, 403):
                    sev = "high" if (r.status_code == 200 and "admin" in path) else "medium"
                    findings.append(_f(f"deep-admin-{path.strip('/').replace('/', '-') or 'root'}", "Admin or sensitive path reachable", sev,
                        f"Path {path} returned HTTP {r.status_code}.", "Restrict admin paths behind auth and IP allowlists.", url=base+path, evidence=f"HTTP {r.status_code}", confidence=0.7))
            for path in SENSITIVE:
                if budget[0] <= 0: break
                budget[0] -= 1
                r = _get(c, "GET", base + path, follow_redirects=False)
                sleep(0.05)
                if r is not None and r.status_code == 200 and len(r.text or "") > 0:
                    findings.append(_f(f"deep-file-{path.strip('/').replace('/', '-')}", "Sensitive file exposed", "high",
                        f"{path} is publicly readable.", "Block access to secrets, backups, config files.", url=base+path, evidence=f"HTTP 200, {len(r.text)} bytes", confidence=0.8))
            for m in ("OPTIONS", "PUT", "DELETE", "TRACE", "PATCH"):
                if budget[0] <= 0: break
                budget[0] -= 1
                r = _get(c, m, base + "/", follow_redirects=False)
                sleep(0.05)
                if r is None: continue
                if m == "TRACE" and r.status_code == 200:
                    findings.append(_f("deep-method-trace", "HTTP TRACE enabled", "medium", "TRACE enabled.", "Disable TRACE.", url=base+"/", evidence=f"TRACE -> {r.status_code}", confidence=0.8))
                if m in ("PUT", "DELETE") and r.status_code not in (401, 403, 405, 501, 404):
                    findings.append(_f(f"deep-method-{m.lower()}", f"Dangerous HTTP method allowed: {m}", "medium", f"{m} returned {r.status_code}.", "Disable unused HTTP methods.", url=base+"/", evidence=f"{m} -> {r.status_code}", confidence=0.6))
            if budget[0] > 0:
                budget[0] -= 1
                try: r = c.get(base + "/", headers={"Host": "evil.example.com", "X-Forwarded-Host": "evil.example.com"}, follow_redirects=False)
                except Exception: r = None
                sleep(0.05)
                if r is not None and ("evil.example.com" in (r.headers.get("location", "") or "") or "evil.example.com" in (r.text or "")):
                    findings.append(_f("deep-host-header-injection", "Host header injection", "medium", "Forged Host reflected.", "Validate Host header against allowlist.", url=base+"/", evidence="evil.example.com reflected", confidence=0.7))
            if budget[0] > 0:
                budget[0] -= 1
                try: r = c.get(base + "/", headers={"Content-Length": "0", "Transfer-Encoding": "chunked, identity"}, follow_redirects=False)
                except Exception: r = None
                sleep(0.05)
                if r is not None and r.status_code >= 500:
                    findings.append(_f("deep-smuggling-indicator", "Possible HTTP request smuggling", "medium", "Conflicting transfer headers caused server error.", "Normalize ambiguous requests.", url=base+"/", evidence=f"HTTP {r.status_code}", confidence=0.4))
            for p in ("redirect", "next", "url", "return", "goto", "dest"):
                if budget[0] <= 0: break
                budget[0] -= 1
                url = f"{base}/?{p}=https://evil.example.com"
                r = _get(c, "GET", url, follow_redirects=False)
                sleep(0.05)
                if r is not None and r.status_code in (301, 302, 303, 307, 308) and "evil.example.com" in r.headers.get("location", ""):
                    findings.append(_f(f"deep-open-redirect-{p}", "Open redirect", "medium", f"Parameter '{p}' redirects externally.", "Validate redirect targets.", url=url, parameter=p, evidence=r.headers.get("location", "")[:120], confidence=0.9))
            for ep in ("/graphql", "/graphiql", "/api/graphql"):
                if budget[0] <= 0: break
                budget[0] -= 1
                url = base + ep
                r = _get(c, "GET", url, follow_redirects=False)
                sleep(0.05)
                if r is not None and r.status_code in (200, 400, 405):
                    budget[0] -= 1
                    try: r2 = c.post(url, content='{"query":"{__schema{queryType{name}}}"}', headers={"Content-Type": "application/json"}, follow_redirects=False)
                    except Exception: r2 = None
                    sleep(0.05)
                    intro = r2 is not None and ("__schema" in (r2.text or "") or "queryType" in (r2.text or ""))
                    if intro:
                        findings.append(_f("deep-graphql-introspection", "GraphQL introspection enabled", "medium", f"Introspection enabled at {ep}.", "Disable introspection in production.", url=url, evidence="introspection succeeded", confidence=0.9))
                    else:
                        findings.append(_f(f"deep-graphql-{ep.strip('/').replace('/', '-')}", "GraphQL endpoint discovered", "info", f"GraphQL reachable at {ep}.", "Require auth and query limits.", url=url, evidence=f"HTTP {r.status_code}", confidence=0.6))
            for path in ("/swagger.json", "/openapi.json", "/api-docs", "/docs"):
                if budget[0] <= 0: break
                budget[0] -= 1
                url = base + path
                r = _get(c, "GET", url, follow_redirects=False)
                sleep(0.05)
                if r is not None and r.status_code == 200 and len(r.text or "") > 50:
                    findings.append(_f(f"deep-api-docs-{path.strip('/').replace('/', '-')}", "API documentation exposed", "low", f"API docs reachable at {path}.", "Restrict API docs.", url=url, evidence=f"HTTP 200, {len(r.text)} bytes", confidence=0.7))
            if budget[0] > 0:
                budget[0] -= 1
                try: r = c.get(base + "/", headers={"X-Forwarded-Host": "evil.example.com"}, follow_redirects=False)
                except Exception: r = None
                sleep(0.05)
                if r is not None:
                    headers = {k.lower(): v for k, v in (r.headers or {}).items()}
                    if "evil.example.com" in (r.text or "") or "evil.example.com" in headers.get("location", ""):
                        cc = headers.get("cache-control", "")
                        if "no-store" not in cc.lower() and "private" not in cc.lower():
                            findings.append(_f("deep-cache-poisoning", "Possible web cache poisoning", "medium", "Unkeyed header reflected in cacheable response.", "Do not reflect unkeyed headers.", url=base+"/", evidence="X-Forwarded-Host reflected", confidence=0.5))
            if budget[0] > 0:
                budget[0] -= 1
                r = _get(c, "GET", base + "/login", follow_redirects=True)
                sleep(0.05)
                if r is not None:
                    body = (r.text or "").lower()
                    if "password" in body and ("<form" in body or "login" in body):
                        findings.append(_f("deep-login-form", "Login form present", "info", "Login form found. Default or weak creds may be in use.", "Enforce strong passwords, MFA, lockout.", url=base+"/login", evidence="password field present", confidence=0.5))
    except Exception as e:
        findings.append(_f("deep-error", "Deep checks failed", "low", str(e), "Try again later.", error=True, confidence=0.0))
    return {"findings": findings}
