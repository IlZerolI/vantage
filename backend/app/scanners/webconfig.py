"""Web configuration checks: headers values, cookies, CORS, methods, listing, files, CVEs."""

import re
import time
import httpx

from .utils import sleep

SENSITIVE_FILES = [
    ".env", ".git/HEAD", ".git/config", ".DS_Store", "backup.zip", "config.php.bak",
    "wp-config.php.bak", "web.config", ".htaccess", "composer.json",
    "package.json", "config.yml", "settings.py", "database.sql",
    "backup.tar.gz", "site.bak", "index.php.bak", "dump.sql", ".env.local",
    ".env.production", "config.bak", "old.zip",
]

WEAK_HEADER_RULES = {
    "strict-transport-security": lambda v: ("max-age" in v.lower() and _hsts_maxage(v) < 15552000),
    "content-security-policy": lambda v: ("unsafe-inline" in v.lower() or "unsafe-eval" in v.lower() or "*" in v),
    "x-frame-options": lambda v: v.strip().upper() not in ("DENY", "SAMEORIGIN"),
    "x-content-type-options": lambda v: v.strip().lower() != "nosniff",
    "referrer-policy": lambda v: "unsafe-url" in v.lower(),
}


def _hsts_maxage(v):
    try:
        return int(v.lower().split("max-age=")[1].split(";")[0].strip())
    except Exception:
        return 0


def _fetch(client, url, **kw):
    try:
        return client.request("GET", url, **kw)
    except Exception:
        return None


def _nvd_lookup(keyword: str) -> list:
    out = []
    try:
        with httpx.Client(timeout=8) as c:
            r = c.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                      params={"keywordSearch": keyword, "resultsPerPage": 5})
        if r.status_code != 200:
            return out
        data = r.json()
        for v in data.get("vulnerabilities", [])[:5]:
            cve = v.get("cve", {})
            cid = cve.get("id")
            desc = ""
            for d in cve.get("descriptions", []):
                if d.get("lang") == "en":
                    desc = d.get("value", "")
            score = None
            metrics = cve.get("metrics", {})
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if key in metrics and metrics[key]:
                    score = metrics[key][0].get("cvssData", {}).get("baseScore")
                    break
            if cid:
                out.append((cid, score, desc[:200]))
    except Exception:
        pass
    sleep(0.3)
    return out


def run_webconfig_scan(domain: str) -> dict:
    result = {"url": None, "headers": {}, "cookies": [], "cors": {}, "methods": [],
              "directory_listing": [], "sensitive_files": [], "cves": [], "findings": []}
    findings = []
    base_https = f"https://{domain}"
    base_http = f"http://{domain}"
    base = None
    headers = {}
    html = ""
    cookies_raw = []

    with httpx.Client(timeout=15, follow_redirects=True, verify=False) as c:
        for b in (base_https, base_http):
            r = _fetch(c, b)
            if r is not None:
                base = b
                result["url"] = str(r.url)
                result["status"] = r.status_code
                headers = {k.lower(): v for k, v in r.headers.items()}
                result["headers"] = headers
                html = r.text or ""
                cookies_raw = r.headers.get_list("set-cookie") if hasattr(r.headers, "get_list") else []
                if not cookies_raw:
                    sc = r.headers.get("set-cookie")
                    cookies_raw = [sc] if sc else []
                result["cookies"] = cookies_raw
                break
            sleep(0.1)

        if base is None:
            findings.append({
                "id": "webconfig-unreachable",
                "title": "Could not fetch site for web config checks",
                "severity": "medium",
                "category": "WebConfig",
                "detail": "Site did not respond on port 80 or 443.",
                "fix": "Make sure the site is reachable.",
                "phase": "Web configuration",
            })
            result["findings"] = findings
            return result

        # Cookie flags summary.
        cookie_count = len(cookies_raw)
        missing_secure = 0
        missing_httponly = 0
        missing_samesite = 0
        samesite_values = set()
        for cookie in cookies_raw:
            low = cookie.lower()
            if "secure" not in low:
                missing_secure += 1
            if "httponly" not in low:
                missing_httponly += 1
            if "samesite" not in low:
                missing_samesite += 1
            else:
                for val in ("samesite=strict", "samesite=lax", "samesite=none"):
                    if val in low:
                        samesite_values.add(val.split("=")[1])
        if cookie_count > 0:
            findings.append({
                "id": "cookie-summary",
                "title": f"Cookies: {cookie_count} set",
                "severity": "info",
                "category": "WebConfig",
                "detail": "SameSite values: " + (", ".join(sorted(samesite_values)) if samesite_values else "none") + ".",
                "fix": "Review cookie flags and scope.",
                "phase": "Web configuration",
                "owasp": "A05:2021 Security Misconfiguration",
                "url": base,
            })
        if missing_secure or missing_httponly or missing_samesite:
            findings.append({
                "id": "cookie-flags-summary",
                "title": "Some cookies are missing security flags",
                "severity": "medium",
                "category": "WebConfig",
                "detail": f"Of {cookie_count} cookies: {missing_secure} missing Secure, {missing_httponly} missing HttpOnly, {missing_samesite} missing SameSite.",
                "fix": "Set Secure, HttpOnly and SameSite on all session cookies.",
                "phase": "Web configuration",
                "owasp": "A05:2021 Security Misconfiguration",
                "url": base,
            })

        # Weak header values.
        for h, rule in WEAK_HEADER_RULES.items():
            if h in headers:
                try:
                    if rule(headers[h]):
                        findings.append({
                            "id": f"header-weak-{h}",
                            "title": f"Weak value for {h}",
                            "severity": "medium",
                            "category": "WebConfig",
                            "detail": f"{h}: {headers[h][:200]}",
                            "fix": f"Strengthen the {h} header value.",
                            "phase": "Web configuration",
                            "owasp": "A05:2021 Security Misconfiguration",
                        })
                except Exception:
                    pass

        # CORS misconfiguration.
        try:
            r = c.get(base, headers={"Origin": "https://evil.example.com"})
            acao = r.headers.get("access-control-allow-origin", "")
            acac = r.headers.get("access-control-allow-credentials", "")
            result["cors"] = {"acao": acao, "acac": acac}
            if acao == "https://evil.example.com":
                sev = "critical" if acac.lower() == "true" else "high"
                findings.append({
                    "id": "cors-reflected-origin",
                    "title": "CORS reflects arbitrary Origin",
                    "severity": sev,
                    "category": "WebConfig",
                    "detail": f"Access-Control-Allow-Origin: {acao}; credentials: {acac}",
                    "fix": "Do not reflect the Origin header. Use a strict allowlist.",
                    "phase": "Web configuration",
                    "owasp": "A05:2021 Security Misconfiguration",
                    "url": base,
                })
            elif acao == "*" and acac.lower() == "true":
                findings.append({
                    "id": "cors-wildcard-creds",
                    "title": "CORS uses wildcard with credentials",
                    "severity": "critical",
                    "category": "WebConfig",
                    "detail": "Access-Control-Allow-Origin: * with Allow-Credentials: true",
                    "fix": "Replace wildcard with a strict origin allowlist.",
                    "phase": "Web configuration",
                    "owasp": "A05:2021 Security Misconfiguration",
                })
        except Exception:
            pass
        sleep(0.1)

        # HTTP methods.
        try:
            r = c.options(base)
            allow = r.headers.get("allow", "")
            result["methods"] = [m.strip() for m in allow.split(",") if m.strip()]
            for m in ("TRACE", "PUT", "DELETE"):
                if m in result["methods"]:
                    findings.append({
                        "id": f"method-{m.lower()}",
                        "title": f"HTTP method {m} is allowed",
                        "severity": "medium" if m != "TRACE" else "low",
                        "category": "WebConfig",
                        "detail": f"Allow header: {allow}",
                        "fix": f"Disable {m} unless required.",
                        "phase": "Web configuration",
                        "owasp": "A05:2021 Security Misconfiguration",
                    })
            # Test TRACE directly.
            try:
                tr = c.request("TRACE", base)
                if tr.status_code == 200 and "TRACE" in (tr.text or ""):
                    findings.append({
                        "id": "method-trace-active",
                        "title": "TRACE method is active (XST risk)",
                        "severity": "medium",
                        "category": "WebConfig",
                        "detail": "Server responded to TRACE with 200.",
                        "fix": "Disable TRACE in the web server.",
                        "phase": "Web configuration",
                        "owasp": "A05:2021 Security Misconfiguration",
                    })
            except Exception:
                pass
        except Exception:
            pass
        sleep(0.1)

        # Directory listing.
        for path in ("/images/", "/uploads/", "/assets/", "/static/", "/files/"):
            r = _fetch(c, base + path)
            if r is not None and r.status_code == 200:
                body = r.text or ""
                if "index of" in body.lower() or "<title>index of" in body.lower():
                    result["directory_listing"].append(path)
                    findings.append({
                        "id": f"dir-listing-{path.strip('/')}",
                        "title": f"Directory listing enabled at {path}",
                        "severity": "medium",
                        "category": "WebConfig",
                        "detail": f"GET {base}{path} returned an index page.",
                        "fix": "Disable directory indexing in the web server.",
                        "phase": "Web configuration",
                        "owasp": "A05:2021 Security Misconfiguration",
                        "url": base + path,
                    })
            sleep(0.05)

        # Sensitive files.
        for fname in SENSITIVE_FILES:
            r = _fetch(c, base + "/" + fname)
            if r is not None and r.status_code == 200 and len(r.content or b"") > 0:
                result["sensitive_files"].append(fname)
                sev = "critical" if fname in (".env", ".git/HEAD", "wp-config.php.bak") else "high"
                findings.append({
                    "id": f"sensitive-file-{fname.replace('/', '-').replace('.', '')}",
                    "title": f"Sensitive file exposed: {fname}",
                    "severity": sev,
                    "category": "WebConfig",
                    "detail": f"GET {base}/{fname} returned 200 ({len(r.content)} bytes).",
                    "fix": f"Remove or restrict access to {fname}.",
                    "phase": "Web configuration",
                    "owasp": "A05:2021 Security Misconfiguration",
                    "url": base + "/" + fname,
                })
            sleep(0.03)

    # CVE mapping from Server/X-Powered-By versions.
    cve_keywords = []
    server = headers.get("server", "")
    if server and any(ch.isdigit() for ch in server):
        cve_keywords.append(server)
    xpb = headers.get("x-powered-by", "")
    if xpb and any(ch.isdigit() for ch in xpb):
        cve_keywords.append(xpb)
    m = re.search(r"<meta[^>]+name=['\"]generator['\"][^>]+content=['\"]([^'\"]+)['\"]", html, re.I)
    if m and any(ch.isdigit() for ch in m.group(1)):
        cve_keywords.append(m.group(1))

    cves_found = []
    for kw in cve_keywords[:3]:
        res = _nvd_lookup(kw)
        for cid, score, desc in res:
            cves_found.append({"id": cid, "score": score, "keyword": kw, "desc": desc})
            sev = "high" if (score or 0) >= 7 else "medium" if (score or 0) >= 4 else "low"
            findings.append({
                "id": f"cve-{cid}",
                "title": f"Possible CVE for {kw}: {cid}",
                "severity": sev,
                "category": "WebConfig",
                "detail": f"{cid} (CVSS {score}): {desc}",
                "fix": "Update the affected software to a patched version.",
                "phase": "Web configuration",
                "owasp": "A06:2021 Vulnerable and Outdated Components",
                "url": base,
            })
        sleep(0.2)
    result["cves"] = cves_found

    # Open directory listing hint.
    findings.append({
        "id": "dir-listing-hint",
        "title": "Open directory listing",
        "severity": "low",
        "category": "WebConfig",
        "detail": "If the server has no index file, it may expose directory listings.",
        "fix": "Disable autoindex / directory listing in the web server config.",
        "phase": "Web configuration",
        "owasp": "A05:2021 Security Misconfiguration",
        "url": base if base else None,
    })

    # Security headers grade.
    key_headers = ["strict-transport-security", "content-security-policy", "x-frame-options",
                   "x-content-type-options", "referrer-policy", "permissions-policy"]
    present = sum(1 for h in key_headers if h in headers)
    score = int(round((present / len(key_headers)) * 100))
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    findings.append({
        "id": "headers-grade",
        "title": f"Security headers grade: {grade}",
        "severity": "info",
        "category": "WebConfig",
        "detail": f"{present} of {len(key_headers)} key security headers present ({score}%).",
        "fix": "Add the missing security headers to improve the grade.",
        "phase": "Web configuration",
        "owasp": "A05:2021 Security Misconfiguration",
        "url": base if base else None,
    })

    # Quick wins grouping.
    quick = [f["title"] for f in findings if f.get("severity") in ("low", "medium") and "header" in f.get("title", "").lower()][:5]
    if quick:
        findings.append({
            "id": "quick-wins",
            "title": "Quick wins",
            "severity": "info",
            "category": "WebConfig",
            "detail": "Easy fixes: " + "; ".join(quick),
            "fix": "Apply these small changes first for fast improvement.",
            "phase": "Web configuration",
            "owasp": "A05:2021 Security Misconfiguration",
            "url": base if base else None,
        })

    result["findings"] = findings
    return result
