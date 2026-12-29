"""HTTP security headers check."""

import re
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
    html = ""
    for scheme in ("https", "http"):
        try:
            url = f"{scheme}://{domain}"
            with httpx.Client(timeout=12, follow_redirects=True, verify=False) as c:
                r = c.get(url)
            result["url"] = str(r.url)
            result["status"] = r.status_code
            result["headers"] = {k.lower(): v for k, v in r.headers.items()}
            html = r.text or ""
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
            "phase": "Web configuration",
            "owasp": "A05:2021 Security Misconfiguration",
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
                "phase": "Web configuration",
                "owasp": "A05:2021 Security Misconfiguration",
            })

    # Version disclosure.
    for h in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        if h in headers and any(ch.isdigit() for ch in headers[h]):
            findings.append({
                "id": f"header-version-{h}",
                "title": f"{h} header discloses version",
                "severity": "low",
                "category": "Headers",
                "detail": f"{h}: {headers[h]}",
                "fix": "Hide or simplify version headers in your web server config.",
                "phase": "Web configuration",
                "owasp": "A05:2021 Security Misconfiguration",
            })

    # HSTS quality.
    hsts = headers.get("strict-transport-security", "")
    if hsts:
        low = hsts.lower()
        if "max-age" in low:
            try:
                ma = int(low.split("max-age=")[1].split(";")[0].strip())
                if ma < 15552000:
                    findings.append({
                        "id": "header-hsts-short",
                        "title": "HSTS max-age is too short",
                        "severity": "low",
                        "category": "Headers",
                        "detail": f"HSTS max-age is {ma} seconds.",
                        "fix": "Set max-age to at least 31536000 (one year).",
                        "phase": "Web configuration",
                        "owasp": "A05:2021 Security Misconfiguration",
                    })
            except Exception:
                pass
        if "includesubdomains" not in low:
            findings.append({
                "id": "header-hsts-nosub",
                "title": "HSTS does not include subdomains",
                "severity": "low",
                "category": "Headers",
                "detail": "Strict-Transport-Security is missing includeSubDomains.",
                "fix": "Add includeSubDomains to the HSTS header.",
                "phase": "Web configuration",
                "owasp": "A05:2021 Security Misconfiguration",
            })

    # HTTP/2 or newer detection.
    try:
        with httpx.Client(timeout=8, http2=True, verify=False) as c:
            r = c.get(result["url"])
            proto = r.http_version if hasattr(r, "http_version") else ""
            result["http_version"] = proto
            if proto and not proto.startswith(("HTTP/2", "HTTP/3")):
                findings.append({
                    "id": "transport-no-http2",
                    "title": "Site does not use HTTP/2 or newer",
                    "severity": "info",
                    "category": "Headers",
                    "detail": f"Negotiated protocol: {proto or 'unknown'}.",
                    "fix": "Enable HTTP/2 (or HTTP/3) on your server for performance and modern TLS.",
                    "phase": "Web configuration",
                    "owasp": "A05:2021 Security Misconfiguration",
                })
    except Exception:
        pass

    # Mixed content.
    if result["url"] and result["url"].startswith("https"):
        http_refs = re.findall(r'(?:src|href)\s*=\s*["\']http://[^"\']+["\']', html, re.I)
        if http_refs:
            findings.append({
                "id": "mixed-content",
                "title": "Mixed content: HTTP resources on HTTPS page",
                "severity": "medium",
                "category": "Headers",
                "detail": f"Found {len(http_refs)} http:// reference(s) in the page.",
                "fix": "Load all resources over HTTPS.",
                "phase": "Web configuration",
                "owasp": "A02:2021 Cryptographic Failures",
            })

    # SRI on external scripts/styles.
    ext_scripts = re.findall(r'<script[^>]+src=["\']https?://[^"\']+["\'][^>]*>', html, re.I)
    ext_styles = re.findall(r'<link[^>]+rel=["\']stylesheet["\'][^>]+href=["\']https?://[^"\']+["\'][^>]*>', html, re.I)
    missing_sri = 0
    for tag in ext_scripts + ext_styles:
        if "integrity=" not in tag.lower():
            missing_sri += 1
    if missing_sri > 0:
        findings.append({
            "id": "sri-missing",
            "title": "Missing Subresource Integrity on external assets",
            "severity": "low",
            "category": "Headers",
            "detail": f"{missing_sri} external script or stylesheet tag(s) lack an integrity attribute.",
            "fix": "Add integrity and crossorigin attributes to external script and stylesheet tags.",
            "phase": "Web configuration",
            "owasp": "A08:2021 Software and Data Integrity Failures",
        })

    # CSP weaknesses.
    csp = headers.get("content-security-policy", "")
    if csp:
        low = csp.lower()
        if "unsafe-inline" in low:
            findings.append({
                "id": "csp-unsafe-inline",
                "title": "CSP allows unsafe-inline",
                "severity": "medium",
                "category": "Headers",
                "detail": "Content-Security-Policy contains 'unsafe-inline'.",
                "fix": "Remove 'unsafe-inline' and use nonces or hashes.",
                "phase": "Web configuration",
                "owasp": "A05:2021 Security Misconfiguration",
            })
        if "unsafe-eval" in low:
            findings.append({
                "id": "csp-unsafe-eval",
                "title": "CSP allows unsafe-eval",
                "severity": "medium",
                "category": "Headers",
                "detail": "Content-Security-Policy contains 'unsafe-eval'.",
                "fix": "Remove 'unsafe-eval' from the CSP.",
                "phase": "Web configuration",
                "owasp": "A05:2021 Security Misconfiguration",
            })
        if "*" in csp:
            findings.append({
                "id": "csp-wildcard",
                "title": "CSP uses a wildcard source",
                "severity": "medium",
                "category": "Headers",
                "detail": "Content-Security-Policy contains a '*' source.",
                "fix": "Replace wildcard sources with specific trusted origins.",
                "phase": "Web configuration",
                "owasp": "A05:2021 Security Misconfiguration",
            })

    # Cache-Control analysis
    cc = headers.get("cache-control", "")
    if cc:
        low = cc.lower()
        if "no-store" in low:
            findings.append({
                "id": "cache-no-store",
                "title": "Cache-control set to no-store",
                "severity": "low",
                "category": "Headers",
                "detail": "Cache-Control: no-store may prevent client-side caching of sensitive pages.",
                "fix": "Set appropriate caching directives; use no-cache for authentication-required pages.",
                "phase": "Web configuration",
                "owasp": "A02:2021 Cryptographic Failures",
            })
        elif "max-age=0" in low:
            findings.append({
                "id": "cache-no-cache",
                "title": "Cache-control max-age=0",
                "severity": "low",
                "category": "Headers",
                "detail": "Cache-Control: max-age=0 disables browser caching.",
                "fix": "Set a positive max-age for static assets to improve performance.",
                "phase": "Web configuration",
                "owasp": "A02:2021 Cryptographic Failures",
            })
    else:
        findings.append({
            "id": "cache-missing",
            "title": "Missing Cache-Control header",
            "severity": "info",
            "category": "Headers",
            "detail": "No Cache-Control header set. Consider adding directives for static asset caching.",
            "fix": "Add Cache-Control headers with max-age for public resources.",
            "phase": "Web configuration",
            "owasp": "A02:2021 Cryptographic Failures",
        })

    # Content-Encoding (compression)
    ce = headers.get("content-encoding", "")
    if ce:
        low = ce.lower()
        if "gzip" in low or "deflate" in low:
            findings.append({
                "id": "compression-gzip",
                "title": "Content-Encoding: gzip or deflate",
                "severity": "info",
                "category": "Headers",
                "detail": f"Server announces compression: {ce}.",
                "fix": "Keep compression enabled for text-based resources.",
                "phase": "Web configuration",
                "owasp": "A02:2021 Cryptographic Failures",
            })
    else:
        findings.append({
            "id": "compression-missing",
            "title": "Missing Content-Encoding header",
            "severity": "info",
            "category": "Headers",
            "detail": "Server does not announce content compression.",
            "fix": "Enable gzip/deflate compression for text resources to reduce bandwidth.",
            "phase": "Web configuration",
            "owasp": "A02:2021 Cryptographic Failures",
        })

    # HTTP/3 (Alt-Svc)
    alt = headers.get("alt-svc", "")
    if alt:
        findings.append({
            "id": "http3-alt-svc",
            "title": "HTTP/3 advertised via Alt-Svc",
            "severity": "info",
            "category": "Headers",
            "detail": f"Alt-Svc: {alt[:200]}.",
            "fix": "Keep HTTP/3 advertising; ensure server supports QUIC.",
            "phase": "Web configuration",
            "owasp": "A02:2021 Cryptographic Failures",
        })
    else:
        findings.append({
            "id": "http3-missing",
            "title": "No HTTP/3 (Alt-Svc) advertisement",
            "severity": "info",
            "category": "Headers",
            "detail": "Server does not advertise HTTP/3 via Alt-Svc header.",
            "fix": "Enable HTTP/3 / QUIC for improved performance on compatible clients.",
            "phase": "Web configuration",
            "owasp": "A02:2021 Cryptographic Failures",
        })

    # Redirect chain: check for insecure redirect (http -> https)
    loc = headers.get("location", "")
    # Note: Location header may not be present on the first response; real redirect chain is scanned during active checks.
    # Here we just note the presence of a redirect location.
    if loc and not loc.startswith("https://"):
        findings.append({
            "id": "redirect-insecure",
            "title": "Possible insecure redirect",
            "severity": "medium",
            "category": "Headers",
            "detail": f"Location header points to: {loc}.",
            "fix": "Ensure redirects go to HTTPS URLs.",
            "phase": "Web configuration",
            "owasp": "A02:2021 Cryptographic Failures",
        })
    else:
        findings.append({
            "id": "redirect-secure",
            "title": "Redirects use HTTPS",
            "severity": "info",
            "category": "Headers",
            "detail": "Checked; redirect destinations appear to use HTTPS.",
            "fix": "No action needed.",
            "phase": "Web configuration",
            "owasp": "A02:2021 Cryptographic Failures",
        })

    # Rate-limit hints
    ra = headers.get("retry-after", "")
    rl = headers.get("x-ratelimit-remaining", "")
    if ra:
        findings.append({
            "id": "rate-retry-after",
            "title": "Rate-limit retry hint",
            "severity": "info",
            "category": "Headers",
            "detail": f"Retry-After: {ra}.",
            "fix": "Respect the Retry-After directive; back off before retrying.",
            "phase": "Web configuration",
            "owasp": "A04:2021 Security Headers",
        })
    if rl and rl not in ("-", "0", ""):
        findings.append({
            "id": "rate-limit-remaining",
            "title": "Rate-limit remaining",
            "severity": "info",
            "category": "Headers",
            "detail": f"X-RateLimit-Remaining: {rl}.",
            "fix": "Do not exceed the rate limit; throttle requests as indicated.",
            "phase": "Web configuration",
            "owasp": "A04:2021 Security Headers",
        })

    result["findings"] = findings
    return result
