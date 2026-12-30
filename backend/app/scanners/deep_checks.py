"""Deeper but bounded pentest checks. Safe, non-destructive probes only."""

import base64
import json
import socket
import ssl
from datetime import datetime
from urllib.parse import urlparse

import httpx

from .utils import sleep

ADMIN_PATHS = ["/admin", "/wp-admin", "/wp-login.php", "/login", "/manager", "/dashboard", "/console", "/phpmyadmin", "/.env", "/.git/config"]
SENSITIVE = ["/.env", "/.git/config", "/.git/HEAD", "/config.php", "/wp-config.php", "/web.config", "/.htpasswd",
             "/backup.zip", "/dump.sql", "/server-status", "/actuator/env", "/swagger.json", "/openapi.json",
             "/api-docs", "/graphql", "/.map", "/main.js.map", "/app.js.map", "/bundle.js.map",
             "/backup.tar.gz", "/backup.sql", "/config.json", "/.env.bak", "/.env.local", "/.git/"]
EXTRA_FILES = ["/robots.txt", "/.well-known/security.txt"]

CORE_HEADERS = ["content-security-policy", "strict-transport-security", "x-frame-options",
                "x-content-type-options", "referrer-policy"]


def _f(fid, title, sev, detail, fix, **kw):
    return {"id": fid, "title": title, "severity": sev, "category": "Deep", "detail": detail, "fix": fix,
            "phase": "Deep checks", "risk": {"critical": "Critical issue.", "high": "High risk.", "medium": "Medium risk.",
            "low": "Low risk.", "info": "Informational."}.get(sev, "Review."),
            "confidence": kw.pop("confidence", 0.6), "evidence": kw.pop("evidence", detail[:200]), "error": False, **kw}


def _get(c, m, u, **kw):
    try:
        return c.request(m, u, **kw)
    except Exception:
        return None


def _headers_map(r):
    if r is None:
        return {}
    try:
        return {str(k).lower(): str(v) for k, v in (r.headers or {}).items()}
    except Exception:
        return {}


def _sample_urls(crawled, base, limit=5):
    urls = [base + "/"]
    for u in (crawled or {}).get("urls", []) or []:
        if u not in urls:
            urls.append(u)
        if len(urls) >= limit:
            break
    return urls[:limit]


def run_deep_checks(domain, crawled=None, auth_headers=None):
    findings = []
    auth_headers = auth_headers or {}
    crawled = crawled or {}
    base = None
    for scheme in ("https", "http"):
        try:
            with httpx.Client(timeout=10, verify=False, follow_redirects=True) as c:
                r = c.get(f"{scheme}://{domain}/")
                if r is not None:
                    base = f"{scheme}://{domain}"
                    break
        except Exception:
            pass
    if not base:
        return {"findings": findings}

    budget = [100]
    https_base = base.startswith("https")
    try:
        with httpx.Client(timeout=10, verify=False, follow_redirects=True, headers=auth_headers) as c:
            root = _get(c, "GET", base + "/", follow_redirects=True)
            sleep(0.05)

            # Admin paths.
            for path in ADMIN_PATHS:
                if budget[0] <= 0:
                    break
                budget[0] -= 1
                r = _get(c, "GET", base + path, follow_redirects=False)
                sleep(0.05)
                if r is not None and r.status_code in (200, 401, 403):
                    sev = "high" if (r.status_code == 200 and "admin" in path) else "medium"
                    findings.append(_f(f"deep-admin-{path.strip('/').replace('/', '-') or 'root'}",
                                      "Admin or sensitive path reachable", sev,
                                      f"Path {path} returned HTTP {r.status_code}.",
                                      "Restrict admin paths behind auth and IP allowlists.",
                                      url=base + path, evidence=f"HTTP {r.status_code}", confidence=0.7))

            # Sensitive files.
            for path in SENSITIVE:
                if budget[0] <= 0:
                    break
                budget[0] -= 1
                r = _get(c, "GET", base + path, follow_redirects=False)
                sleep(0.05)
                if r is not None and r.status_code == 200 and len(r.text or "") > 0:
                    findings.append(_f(f"deep-file-{path.strip('/').replace('/', '-')}",
                                      "Sensitive file exposed", "high",
                                      f"{path} is publicly readable.",
                                      "Block access to secrets, backups, config files.",
                                      url=base + path, evidence=f"HTTP 200, {len(r.text)} bytes", confidence=0.8))

            # HTTP methods.
            for m in ("OPTIONS", "PUT", "DELETE", "TRACE", "PATCH"):
                if budget[0] <= 0:
                    break
                budget[0] -= 1
                r = _get(c, m, base + "/", follow_redirects=False)
                sleep(0.05)
                if r is None:
                    continue
                if m == "TRACE" and r.status_code == 200:
                    findings.append(_f("deep-method-trace", "HTTP TRACE enabled", "medium",
                                      "TRACE enabled.", "Disable TRACE.", url=base + "/",
                                      evidence=f"TRACE -> {r.status_code}", confidence=0.8))
                if m in ("PUT", "DELETE") and r.status_code not in (401, 403, 405, 501, 404):
                    findings.append(_f(f"deep-method-{m.lower()}", f"Dangerous HTTP method allowed: {m}", "medium",
                                      f"{m} returned {r.status_code}.", "Disable unused HTTP methods.",
                                      url=base + "/", evidence=f"{m} -> {r.status_code}", confidence=0.6))

            # Host header injection.
            if budget[0] > 0:
                budget[0] -= 1
                try:
                    r = c.get(base + "/", headers={"Host": "evil.example.com", "X-Forwarded-Host": "evil.example.com"},
                              follow_redirects=False)
                except Exception:
                    r = None
                sleep(0.05)
                if r is not None and ("evil.example.com" in (r.headers.get("location", "") or "")
                                     or "evil.example.com" in (r.text or "")):
                    findings.append(_f("deep-host-header-injection", "Host header injection", "medium",
                                      "Forged Host reflected.", "Validate Host header against allowlist.",
                                      url=base + "/", evidence="evil.example.com reflected", confidence=0.7))

            # Request smuggling indicator.
            if budget[0] > 0:
                budget[0] -= 1
                try:
                    r = c.get(base + "/", headers={"Content-Length": "0", "Transfer-Encoding": "chunked, identity"},
                              follow_redirects=False)
                except Exception:
                    r = None
                sleep(0.05)
                if r is not None and r.status_code >= 500:
                    findings.append(_f("deep-smuggling-indicator", "Possible HTTP request smuggling", "medium",
                                      "Conflicting transfer headers caused server error.", "Normalize ambiguous requests.",
                                      url=base + "/", evidence=f"HTTP {r.status_code}", confidence=0.4))

            # Open redirect.
            for p in ("redirect", "next", "url", "return", "goto", "dest"):
                if budget[0] <= 0:
                    break
                budget[0] -= 1
                url = f"{base}/?{p}=https://evil.example.com"
                r = _get(c, "GET", url, follow_redirects=False)
                sleep(0.05)
                if r is not None and r.status_code in (301, 302, 303, 307, 308) and "evil.example.com" in r.headers.get("location", ""):
                    findings.append(_f(f"deep-open-redirect-{p}", "Open redirect", "medium",
                                      f"Parameter '{p}' redirects externally.", "Validate redirect targets.",
                                      url=url, parameter=p, evidence=r.headers.get("location", "")[:120], confidence=0.9))

            # GraphQL.
            for ep in ("/graphql", "/graphiql", "/api/graphql"):
                if budget[0] <= 0:
                    break
                budget[0] -= 1
                url = base + ep
                r = _get(c, "GET", url, follow_redirects=False)
                sleep(0.05)
                if r is not None and r.status_code in (200, 400, 405):
                    budget[0] -= 1
                    try:
                        r2 = c.post(url, content='{"query":"{__schema{queryType{name}}}"}',
                                    headers={"Content-Type": "application/json"}, follow_redirects=False)
                    except Exception:
                        r2 = None
                    sleep(0.05)
                    intro = r2 is not None and ("__schema" in (r2.text or "") or "queryType" in (r2.text or ""))
                    if intro:
                        findings.append(_f("deep-graphql-introspection", "GraphQL introspection enabled", "medium",
                                          f"Introspection enabled at {ep}.", "Disable introspection in production.",
                                          url=url, evidence="introspection succeeded", confidence=0.9))
                    else:
                        findings.append(_f(f"deep-graphql-{ep.strip('/').replace('/', '-')}", "GraphQL endpoint discovered",
                                          "info", f"GraphQL reachable at {ep}.", "Require auth and query limits.",
                                          url=url, evidence=f"HTTP {r.status_code}", confidence=0.6))

            # API docs.
            for path in ("/swagger.json", "/openapi.json", "/api-docs", "/docs"):
                if budget[0] <= 0:
                    break
                budget[0] -= 1
                url = base + path
                r = _get(c, "GET", url, follow_redirects=False)
                sleep(0.05)
                if r is not None and r.status_code == 200 and len(r.text or "") > 50:
                    findings.append(_f(f"deep-api-docs-{path.strip('/').replace('/', '-')}", "API documentation exposed",
                                      "low", f"API docs reachable at {path}.", "Restrict API docs.",
                                      url=url, evidence=f"HTTP 200, {len(r.text)} bytes", confidence=0.7))

            # Cache poisoning.
            if budget[0] > 0:
                budget[0] -= 1
                try:
                    r = c.get(base + "/", headers={"X-Forwarded-Host": "evil.example.com"}, follow_redirects=False)
                except Exception:
                    r = None
                sleep(0.05)
                if r is not None:
                    headers = {k.lower(): v for k, v in (r.headers or {}).items()}
                    if "evil.example.com" in (r.text or "") or "evil.example.com" in headers.get("location", ""):
                        cc = headers.get("cache-control", "")
                        if "no-store" not in cc.lower() and "private" not in cc.lower():
                            findings.append(_f("deep-cache-poisoning", "Possible web cache poisoning", "medium",
                                              "Unkeyed header reflected in cacheable response.", "Do not reflect unkeyed headers.",
                                              url=base + "/", evidence="X-Forwarded-Host reflected", confidence=0.5))

            # Login form.
            if budget[0] > 0:
                budget[0] -= 1
                r = _get(c, "GET", base + "/login", follow_redirects=True)
                sleep(0.05)
                if r is not None:
                    body = (r.text or "").lower()
                    if "password" in body and ("<form" in body or "login" in body):
                        findings.append(_f("deep-login-form", "Login form present", "info",
                                          "Login form found. Default or weak creds may be in use.",
                                          "Enforce strong passwords, MFA, lockout.", url=base + "/login",
                                          evidence="password field present", confidence=0.5))

            # --- New deep checks ---

            # CORS misconfiguration with credentials.
            if budget[0] > 0:
                budget[0] -= 1
                try:
                    r = c.get(base + "/", headers={"Origin": "https://evil.example.com"}, follow_redirects=False)
                except Exception:
                    r = None
                sleep(0.05)
                if r is not None:
                    h = _headers_map(r)
                    acao = h.get("access-control-allow-origin", "")
                    acac = h.get("access-control-allow-credentials", "")
                    if acac.lower() == "true" and (acao == "*" or "evil.example.com" in acao):
                        sev = "high" if "evil.example.com" in acao else "medium"
                        findings.append(_f("deep-cors-credentials", "CORS misconfiguration with credentials", sev,
                                          "CORS allows credentials with a permissive origin.",
                                          "Restrict CORS origins and disable credentials for wildcard origins.",
                                          url=base + "/", evidence=f"ACAO={acao}; ACAC={acac}", confidence=0.8))

            # JWT and session cookie weak spots.
            if root is not None:
                try:
                    set_cookies = root.headers.get_list("set-cookie") if hasattr(root.headers, "get_list") else []
                except Exception:
                    set_cookies = []
                if not set_cookies:
                    sc = root.headers.get("set-cookie")
                    set_cookies = [sc] if sc else []
                for cookie in set_cookies:
                    name = cookie.split("=", 1)[0].strip().lower() if "=" in cookie else ""
                    low = cookie.lower()
                    missing = []
                    if "secure" not in low:
                        missing.append("Secure")
                    if "httponly" not in low:
                        missing.append("HttpOnly")
                    if "samesite" not in low:
                        missing.append("SameSite")
                    looks_session = any(k in name for k in ("session", "token", "jwt", "auth", "sid"))
                    if looks_session and missing:
                        findings.append(_f(f"deep-cookie-flags-{name or 'cookie'}",
                                          "Session cookie missing security flags", "medium",
                                          f"Cookie '{name}' is missing: {', '.join(missing)}.",
                                          "Set Secure, HttpOnly and SameSite on session cookies.",
                                          url=base + "/", evidence=cookie[:160], confidence=0.7))
                    # JWT alg inspection (header only).
                    if looks_session and "=" in cookie:
                        value = cookie.split("=", 1)[1].split(";", 1)[0].strip()
                        if value.count(".") == 2:
                            try:
                                part = value.split(".")[0]
                                part += "=" * (-len(part) % 4)
                                header = json.loads(base64.urlsafe_b64decode(part.encode()))
                                alg = (header.get("alg") or "").upper()
                                if alg == "NONE":
                                    findings.append(_f(f"deep-jwt-alg-none-{name or 'token'}",
                                                      "JWT uses 'none' algorithm", "high",
                                                      "A JWT was found with alg=none.",
                                                      "Reject tokens with alg=none and enforce strong algorithms.",
                                                      url=base + "/", evidence=f"alg={alg}", confidence=0.9))
                                elif alg and alg not in ("RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "EDDSA"):
                                    findings.append(_f(f"deep-jwt-weak-alg-{name or 'token'}",
                                                      "JWT uses a weak algorithm", "medium",
                                                      f"JWT algorithm {alg} may be weak.",
                                                      "Use RS256/ES256 or another strong algorithm.",
                                                      url=base + "/", evidence=f"alg={alg}", confidence=0.6))
                            except Exception:
                                pass

            # Missing security headers per page.
            sample = _sample_urls(crawled, base, 6)
            missing_by_header = {h: [] for h in CORE_HEADERS}
            for u in sample:
                if budget[0] <= 0:
                    break
                budget[0] -= 1
                r = _get(c, "GET", u, follow_redirects=True)
                sleep(0.05)
                if r is None or r.status_code != 200:
                    continue
                hm = _headers_map(r)
                for h in CORE_HEADERS:
                    if h not in hm:
                        missing_by_header[h].append(u)
            for h, pages in missing_by_header.items():
                if not pages:
                    continue
                sev = "medium" if h in ("content-security-policy", "strict-transport-security", "x-frame-options") else "low"
                shown = pages[:5]
                findings.append(_f(f"deep-missing-header-{h.replace('-', '')}",
                                  f"Missing security header on pages: {h}", sev,
                                  f"{h} is missing on {len(pages)} page(s).",
                                  f"Add the {h} header to all responses.",
                                  url=shown[0], evidence=", ".join(shown), confidence=0.8))

            # Verbose error / stack trace hints.
            probe_urls = [base + "/this-path-does-not-exist-xyz", base + "/?id=1'"]
            trace_found = False
            trace_evidence = ""
            for u in probe_urls:
                if budget[0] <= 0:
                    break
                budget[0] -= 1
                r = _get(c, "GET", u, follow_redirects=True)
                sleep(0.05)
                if r is None:
                    continue
                body = (r.text or "")[:4000]
                keywords = ("traceback", "stack trace", "exception", "syntax error", "sql", "at line", "undefined index")
                hits = [k for k in keywords if k in body.lower()]
                if hits:
                    trace_found = True
                    trace_evidence = ", ".join(hits)
                    break
            if trace_found:
                findings.append(_f("deep-verbose-error", "Verbose error or stack trace exposed", "medium",
                                  "Error responses reveal implementation details.",
                                  "Return generic error pages and disable debug output.",
                                  url=probe_urls[0], evidence=trace_evidence, confidence=0.6))

            # Mixed content and insecure form actions.
            if https_base:
                mixed_count = 0
                insecure_forms = 0
                example = ""
                for u in sample:
                    if budget[0] <= 0:
                        break
                    budget[0] -= 1
                    r = _get(c, "GET", u, follow_redirects=True)
                    sleep(0.05)
                    if r is None or r.status_code != 200:
                        continue
                    html = r.text or ""
                    # mixed content: http:// in src/href on https page
                    import re
                    for m in re.finditer(r'(?:src|href)\s*=\s*["\']http://[^"\']+["\']', html, re.I):
                        mixed_count += 1
                        if not example:
                            example = m.group(0)[:120]
                    for m in re.finditer(r'<form[^>]*action\s*=\s*["\']http://[^"\']+["\']', html, re.I):
                        insecure_forms += 1
                        if not example:
                            example = m.group(0)[:120]
                if mixed_count or insecure_forms:
                    findings.append(_f("deep-mixed-content", "Mixed content or insecure form action", "medium",
                                      f"Found {mixed_count} mixed-content reference(s) and {insecure_forms} insecure form action(s).",
                                      "Serve all resources and form actions over HTTPS.",
                                      url=base + "/", evidence=example or "http:// references found", confidence=0.7))

            # TLS certificate chain and expiry.
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((domain, 443), timeout=10) as sock:
                    with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                        cert = ssock.getpeercert()
                if cert and cert.get("notAfter"):
                    expiry = datetime.strptime(cert.get("notAfter"), "%b %d %H:%M:%S %Y %Z")
                    days = (expiry - datetime.utcnow()).days
                    if days < 30:
                        sev = "high" if days < 7 else "medium"
                        findings.append(_f("deep-tls-expiry", "TLS certificate expires soon", sev,
                                          f"Certificate expires in {days} days.",
                                          "Renew the TLS certificate before expiry.",
                                          url=base + "/", evidence=f"notAfter={cert.get('notAfter')}", confidence=0.9))
                    # issuer info as low finding if self-signed-ish
                    issuer = dict(x[0] for x in cert.get("issuer", [])) if cert.get("issuer") else {}
                    if issuer.get("organizationName", "").lower() in ("", "self") :
                        pass
            except Exception:
                pass

    except Exception as e:
        findings.append(_f("deep-error", "Deep checks failed", "low", str(e), "Try again later.", error=True, confidence=0.0))
    return {"findings": findings}
