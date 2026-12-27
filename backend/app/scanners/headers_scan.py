"""HTTP security headers check."""

import httpx

SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS", "high",
        "Add Strict-Transport-Security header with max-age=31536000; includeSubDomains."),
    "content-security-policy": ("CSP", "high",
        "Add a Content-Security-Policy header to reduce XSS risk."),
    "x-frame-options": ("X-Frame-Options", "medium",
        "Add X-Frame-Options: DENY or SAMEORIGIN to prevent clickjacking."),
    "x-content-type-options": ("X-Content-Type-Options", "low",
        "Add X-Content-Type-Options: nosniff."),
    "referrer-policy": ("Referrer-Policy", "low",
        "Add Referrer-Policy: strict-origin-when-cross-origin."),
    "permissions-policy": ("Permissions-Policy", "low",
        "Add a Permissions-Policy header to limit browser features."),
}


def run_headers_scan(domain: str) -> dict:
    result = {"url": None, "status": None, "headers": {}, "findings": []}
    findings = []
    url = None
    for scheme in ("https", "http"):
        try:
            url = f"{scheme}://{domain}"
            with httpx.Client(timeout=12, follow_redirects=True, verify=False) as c:
                r = c.get(url)
            result["url"] = str(r.url)
            result["status"] = r.status_code
            result["headers"] = {k.lower(): v for k, v in r.headers.items()}
            break
        except Exception as e:
            result["error"] = str(e)
            url = None
    if url is None or result["status"] is None:
        findings.append({
            "id": "headers-unreachable",
            "title": "Could not fetch HTTP headers",
            "severity": "medium",
            "category": "Headers",
            "detail": result.get("error", "unknown error"),
            "fix": "Make sure the site responds on port 80 or 443.",
        })
        result["findings"] = findings
        return result

    headers = result["headers"]
    for h, (name, sev, fix) in SECURITY_HEADERS.items():
        if h not in headers:
            findings.append({
                "id": f"header-missing-{h}",
                "title": f"Missing {name} header",
                "severity": sev,
                "category": "Headers",
                "detail": f"The {name} security header is not set.",
                "fix": fix,
            })
    if "server" in headers:
        findings.append({
            "id": "header-server-leak",
            "title": "Server header reveals software version",
            "severity": "low",
            "category": "Headers",
            "detail": f"Server: {headers['server']}",
            "fix": "Hide or simplify the Server header in your web server config.",
        })
    hsts = headers.get("strict-transport-security", "")
    if hsts and "max-age" in hsts:
        try:
            ma = int(hsts.split("max-age=")[1].split(";")[0].strip())
            if ma < 15552000:
                findings.append({
                    "id": "header-hsts-short",
                    "title": "HSTS max-age is too short",
                    "severity": "low",
                    "category": "Headers",
                    "detail": f"HSTS max-age is {ma} seconds.",
                    "fix": "Set max-age to at least 31536000 (one year).",
                })
        except Exception:
            pass
    result["findings"] = findings
    return result
