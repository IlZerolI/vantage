"""Active web checks: SQLi, XSS, open redirect, LFI, SSRF (guarded), CSRF."""

import re
import time
import httpx
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from .utils import sleep

SQL_ERRORS = [
    "sql syntax", "mysql", "postgresql", "ora-", "sqlite", "unclosed quotation",
    "quoted string not properly terminated", "syntax error", "odbc", "jdbc",
    "you have an error in your sql", "warning: mysql",
]

SQLI_ERROR_PAYLOADS = ["'", '"', "' OR '1'='1", '" OR "1"="1', "1' AND '1'='2", "1; --", "1' ORDER BY 1--", "1' UNION SELECT NULL--"]
SQLI_BOOL_PAYLOADS = [("1 AND 1=1", "1 AND 1=2")]
SQLI_TIME_PAYLOADS = ["' AND SLEEP(3)--", "'; WAITFOR DELAY '0:0:3'--"]

XSS_PAYLOADS = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>"]

REDIRECT_PARAMS = {"redirect", "next", "url", "return", "returnto", "return_url", "goto", "dest", "destination", "redir"}
LFI_PAYLOADS = ["../../../../etc/passwd"]
SSRF_PARAMS = {"url", "src", "source", "fetch", "callback", "webhook", "proxy"}
SSRF_SAFE_TARGET = "http://example.com"

CSRF_TOKEN_NAMES = ("csrf", "token", "_token", "authenticity_token", "csrftoken")


def _fetch(client, method, url, **kw):
    try:
        return client.request(method, url, **kw)
    except Exception:
        return None


def _candidate_urls(domain: str, base: str, html: str) -> list:
    urls = [base + "/", base + "/search?q=test", base + "/page?id=1"]
    # Extract links with query strings from homepage.
    for m in re.finditer(r'href=["\']([^"\']+)["\']', html or ""):
        href = m.group(1)
        if "?" in href and ("http" in href or href.startswith("/")):
            if href.startswith("/"):
                href = base + href
            if href.startswith("http") and domain in href:
                urls.append(href)
    # de-dupe
    seen = set()
    out = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out[:8]


def _inject_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [value]
    new_query = urlencode(qs, doseq=True)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))


def _get_params(url: str) -> list:
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    if qs:
        return list(qs.keys())
    # Default test params if none present.
    return ["id", "q"]


def run_active_checks(domain: str, crawled: dict = None, auth_headers: dict = None) -> dict:
    result = {"tested_urls": [], "findings": []}
    findings = []
    base_https = f"https://{domain}"
    base_http = f"http://{domain}"
    base = None
    html = ""
    auth_headers = auth_headers or {}
    crawled = crawled or {}
    with httpx.Client(timeout=15, follow_redirects=True, verify=False, headers=auth_headers) as c:
        for b in (base_https, base_http):
            r = _fetch(c, "GET", b)
            if r is not None:
                base = b
                html = r.text or ""
                break
            sleep(0.1)
        if base is None:
            result["findings"] = findings
            return result

        if crawled.get("urls"):
            urls = list(crawled["urls"])[:12]
            # Add form action URLs with their inputs as query params.
            for f in (crawled.get("forms") or []):
                action = f.get("action")
                inputs = f.get("inputs") or []
                if action and inputs:
                    q = "&".join(f"{inp}=test" for inp in inputs[:5])
                    urls.append(action + ("?" + q if q else ""))
        else:
            urls = _candidate_urls(domain, base, html)
        # Ensure at least one URL with params.
        if not any("?" in u for u in urls):
            urls = urls + [base + "/?id=1"]
        result["tested_urls"] = urls

        request_count = 0
        MAX_REQUESTS = 120

        def budget_ok():
            nonlocal request_count
            return request_count < MAX_REQUESTS

        # SQLi + XSS + LFI per URL/param.
        for url in urls:
            if not budget_ok():
                break
            params = _get_params(url)
            # Ensure URL has params; if not, add id=1.
            if "?" not in url:
                url = url + "?id=1"
                params = ["id"]
            for param in params[:3]:
                # SQLi error-based.
                for payload in SQLI_ERROR_PAYLOADS:
                    if not budget_ok():
                        break
                    test_url = _inject_param(url, param, payload)
                    r = _fetch(c, "GET", test_url)
                    request_count += 1
                    if r is not None:
                        body = (r.text or "").lower()
                        if any(e in body for e in SQL_ERRORS):
                            findings.append({
                                "id": f"sqli-error-{param}",
                                "title": "Possible SQL injection (error-based)",
                                "severity": "high",
                                "category": "Active",
                                "detail": f"Parameter '{param}' returned a database error pattern.",
                                "fix": "Use parameterized queries or an ORM. Never concatenate user input into SQL.",
                                "phase": "Active checks",
                                "owasp": "A03:2021 Injection",
                                "url": test_url,
                                "parameter": param,
                                "evidence": payload,
                            })
                            break
                    sleep(0.05)
                # SQLi boolean-based: compare response length for true vs false.
                if budget_ok():
                    true_url = _inject_param(url, param, "1 AND 1=1")
                    false_url = _inject_param(url, param, "1 AND 1=2")
                    r1 = _fetch(c, "GET", true_url); request_count += 1
                    r2 = _fetch(c, "GET", false_url); request_count += 1
                    if r1 is not None and r2 is not None:
                        if abs(len(r1.text or "") - len(r2.text or "")) > 50:
                            findings.append({
                                "id": f"sqli-bool-{param}",
                                "title": "Possible SQL injection (boolean-based)",
                                "severity": "high",
                                "category": "Active",
                                "detail": f"Parameter '{param}' shows different responses for true/false conditions.",
                                "fix": "Use parameterized queries or an ORM.",
                                "phase": "Active checks",
                                "owasp": "A03:2021 Injection",
                                "url": url,
                                "parameter": param,
                                "evidence": "1 AND 1=1 vs 1 AND 1=2",
                            })
                # SQLi time-blind (one payload).
                if budget_ok():
                    import time as _t
                    for payload in SQLI_TIME_PAYLOADS[:1]:
                        test_url = _inject_param(url, param, payload)
                        start = _t.time()
                        r = _fetch(c, "GET", test_url)
                        request_count += 1
                        elapsed = _t.time() - start
                        if r is not None and elapsed >= 2.5:
                            findings.append({
                                "id": f"sqli-time-{param}",
                                "title": "Possible SQL injection (time-based)",
                                "severity": "high",
                                "category": "Active",
                                "detail": f"Parameter '{param}' caused a {elapsed:.1f}s delay.",
                                "fix": "Use parameterized queries or an ORM.",
                                "phase": "Active checks",
                                "owasp": "A03:2021 Injection",
                                "url": test_url,
                                "parameter": param,
                                "evidence": payload,
                            })
                        sleep(0.05)
                # XSS reflected.
                for payload in XSS_PAYLOADS:
                    if not budget_ok():
                        break
                    test_url = _inject_param(url, param, payload)
                    r = _fetch(c, "GET", test_url)
                    request_count += 1
                    if r is not None and payload in (r.text or ""):
                        findings.append({
                            "id": f"xss-reflected-{param}",
                            "title": "Possible reflected XSS",
                            "severity": "medium",
                            "category": "Active",
                            "detail": f"Payload reflected unescaped in parameter '{param}'. Context: check if inside attribute or script.",
                            "fix": "Encode output and implement a Content-Security-Policy.",
                            "phase": "Active checks",
                            "owasp": "A03:2021 Injection",
                            "url": test_url,
                            "parameter": param,
                            "evidence": payload,
                        })
                        break
                    sleep(0.05)
                # LFI.
                for payload in LFI_PAYLOADS:
                    if not budget_ok():
                        break
                    test_url = _inject_param(url, param, payload)
                    r = _fetch(c, "GET", test_url)
                    request_count += 1
                    if r is not None and ("root:" in (r.text or "") or "[extensions]" in (r.text or "")):
                        findings.append({
                            "id": f"lfi-{param}",
                            "title": "Possible local file inclusion",
                                                        "severity": "high",
                            "category": "Active",
                            "detail": f"Parameter '{param}' may read local files.",
                            "fix": "Validate and allowlist file paths. Do not pass user input to file functions.",
                            "phase": "Active checks",
                            "owasp": "A01:2021 Broken Access Control",
                            "url": test_url,
                            "parameter": param,
                            "evidence": payload,
                        })
                        break
                    sleep(0.05)

        # Open redirect.
        for url in urls:
            if not budget_ok():
                break
            parsed = urlparse(url)
            params = list(parse_qs(parsed.query, keep_blank_values=True).keys()) or ["next"]
            # Test by adding redirect params.
            for rparam in ("redirect", "next", "url", "return"):
                if not budget_ok():
                    break
                test_url = base + "/?" + rparam + "=https://evil.example.com"
                r = _fetch(c, "GET", test_url, follow_redirects=False)
                request_count += 1
                if r is not None and r.status_code in (301, 302, 303, 307, 308):
                    loc = r.headers.get("location", "")
                    if "evil.example.com" in loc:
                        findings.append({
                            "id": f"open-redirect-{rparam}",
                            "title": "Open redirect",
                            "severity": "medium",
                            "category": "Active",
                            "detail": f"Parameter '{rparam}' redirects to an external host.",
                            "fix": "Validate redirect targets against an allowlist of trusted hosts.",
                            "phase": "Active checks",
                            "owasp": "A01:2021 Broken Access Control",
                            "url": test_url,
                            "parameter": rparam,
                            "evidence": loc,
                        })
                sleep(0.05)

        # SSRF: detect params that look like URL fetchers; probe with safe external target only.
        for url in urls:
            if not budget_ok():
                break
            parsed = urlparse(url)
            params = list(parse_qs(parsed.query, keep_blank_values=True).keys())
            for param in params:
                if param.lower() in SSRF_PARAMS:
                    test_url = _inject_param(url, param, SSRF_SAFE_TARGET)
                    r = _fetch(c, "GET", test_url)
                    request_count += 1
                    findings.append({
                        "id": f"ssrf-potential-{param}",
                        "title": "Potential SSRF parameter",
                        "severity": "low",
                        "category": "Active",
                        "detail": f"Parameter '{param}' may fetch remote URLs.",
                        "fix": "Validate and allowlist URLs. Block internal and metadata IP ranges.",
                        "phase": "Active checks",
                        "owasp": "A10:2021 Server-Side Request Forgery",
                        "url": url,
                        "parameter": param,
                    })
                    sleep(0.05)

        # CSRF token presence on forms.
        forms = re.findall(r"<form[^>]*>(.*?)</form>", html or "", re.I | re.S)
        for i, form in enumerate(forms):
            has_token = any(name in form.lower() for name in CSRF_TOKEN_NAMES)
            method_m = re.search(r"method=['\"]([a-zA-Z]+)['\"]", form, re.I)
            method = (method_m.group(1).lower() if method_m else "get")
            if method == "post" and not has_token:
                findings.append({
                    "id": f"csrf-missing-{i}",
                    "title": "POST form without CSRF token",
                    "severity": "medium",
                    "category": "Active",
                    "detail": "A POST form was found without a CSRF token field.",
                    "fix": "Add a CSRF token to every state-changing form and validate it server-side.",
                    "phase": "Active checks",
                    "owasp": "A01:2021 Broken Access Control",
                    "url": base,
                })

    result["findings"] = findings
    return result
