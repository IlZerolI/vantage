"""Recon and fingerprinting: tech detection, robots, sitemap, common paths."""

import re
import httpx
from urllib.parse import urljoin

from .utils import sleep


TECH_SIGNATURES = {
    "WordPress": [r"wp-content", r"wp-includes", r'<meta name="generator" content="WordPress'],
    "Drupal": [r"Drupal", r"sites/default/files"],
    "Joomla": [r"Joomla", r"/components/com_"],
    "Shopify": [r"cdn.shopify.com", r"Shopify"],
    "React": [r"react", r"_react", r"__NEXT_DATA__"],
    "Next.js": [r"__NEXT_DATA__", r"_next/static"],
    "Vue": [r"vue", r"__VUE__"],
    "Angular": [r"ng-version", r"angular"],
    "Django": [r"csrfmiddlewaretoken", r"django"],
    "Laravel": [r"laravel", r"XSRF-TOKEN"],
    "Rails": [r"rails", r"authenticity_token"],
    "ASP.NET": [r"__VIEWSTATE", r"asp.net", r"X-AspNet-Version"],
    "Express": [r"Express", r"X-Powered-By: Express"],
    "PHP": [r"\.php", r"PHPSESSID"],
}

SERVER_MAP = {
    "apache": "Apache",
    "nginx": "Nginx",
    "iis": "Microsoft IIS",
    "cloudflare": "Cloudflare",
    "litespeed": "LiteSpeed",
    "caddy": "Caddy",
}


def _fetch(client, url):
    try:
        return client.get(url)
    except Exception:
        return None


def detect_tech(headers: dict, html: str, cookies: str) -> list:
    found = []
    # Server
    server = headers.get("server", "")
    if server:
        found.append(f"Server: {server}")
    # X-Powered-By
    xpb = headers.get("x-powered-by", "")
    if xpb:
        found.append(f"X-Powered-By: {xpb}")
    # Generator meta
    m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', html, re.I)
    if m:
        found.append(f"Generator: {m.group(1)}")
    # Frameworks/CMS from html + headers blob
    blob = (html + " " + str(headers) + " " + cookies).lower()
    for name, sigs in TECH_SIGNATURES.items():
        for sig in sigs:
            if re.search(sig, blob, re.I):
                if name not in found:
                    found.append(name)
                break
    # Cookies
    if "phpsessid" in cookies.lower():
        if "PHP" not in found:
            found.append("PHP (session cookie)")
    if "csrftoken" in cookies.lower() or "csrfmiddlewaretoken" in html.lower():
        if "Django" not in found:
            found.append("Django (csrf token)")
    if "wp-settings" in cookies.lower():
        if "WordPress" not in found:
            found.append("WordPress")
    return found



WAF_SIGNATURES = {
    "Cloudflare": ["cf-ray", "cloudflare", "__cfduid"],
    "AWS WAF": ["awswaf", "x-amzn-requestid"],
    "Akamai": ["akamai", "akamaighost"],
    "Imperva": ["incap_ses", "visid_incap", "imperva"],
    "Sucuri": ["sucuri", "x-sucuri"],
    "ModSecurity": ["mod_security", "modsecurity"],
    "F5 BIG-IP": ["bigip", "f5"],
}


def detect_waf(headers: dict, body: str) -> str:
    blob = (str(headers) + " " + (body or "")).lower()
    for name, sigs in WAF_SIGNATURES.items():
        for sig in sigs:
            if sig in blob:
                return name
    return ""


def run_recon_scan(domain: str) -> dict:
    result = {"tech": [], "robots": None, "sitemap_urls": 0, "paths": [], "findings": []}
    findings = []
    base_https = f"https://{domain}"
    base_http = f"http://{domain}"
    tech = []
    html = ""
    headers = {}
    cookies = ""
    url_used = None

    with httpx.Client(timeout=15, follow_redirects=True, verify=False) as c:
        for base in (base_https, base_http):
            r = _fetch(c, base)
            if r is not None:
                url_used = str(r.url)
                headers = {k.lower(): v for k, v in r.headers.items()}
                html = r.text or ""
                cookies = r.headers.get("set-cookie", "") or ""
                tech = detect_tech(headers, html, cookies)
                result["url"] = url_used
                result["status"] = r.status_code
                result["headers"] = headers
                break
            sleep(0.1)

        # robots.txt
        for base in (base_https, base_http):
            r = _fetch(c, base + "/robots.txt")
            if r is not None and r.status_code == 200:
                result["robots"] = r.text[:2000]
                # Disallowed paths
                disallowed = re.findall(r"Disallow:\s*(.+)", result["robots"], re.I)
                result["robots_disallowed"] = [d.strip() for d in disallowed]
                if any(any(k in d.lower() for k in ("admin", "backup", "config", "private", "secret")) for d in disallowed):
                    findings.append({
                        "id": "recon-robots-sensitive",
                        "title": "robots.txt discloses sensitive paths",
                        "severity": "low",
                        "category": "Recon",
                        "detail": "robots.txt lists paths that may be sensitive: " + ", ".join(disallowed[:10]),
                        "fix": "Do not rely on robots.txt for security. Protect sensitive paths with authentication.",
                        "phase": "Reconnaissance",
                        "owasp": "A05:2021 Security Misconfiguration",
                    })
                break
            sleep(0.05)

        # sitemap.xml
        for base in (base_https, base_http):
            r = _fetch(c, base + "/sitemap.xml")
            if r is not None and r.status_code == 200:
                urls = re.findall(r"<loc>([^<]+)</loc>", r.text)
                result["sitemap_urls"] = len(urls)
                result["sitemap_sample"] = urls[:10]
                break
            sleep(0.05)

        # security.txt
        for base in (base_https, base_http):
            r = _fetch(c, base + "/.well-known/security.txt")
            if r is not None and r.status_code == 200:
                result["security_txt"] = r.text[:2000]
                txt = r.text
                if "Contact:" not in txt:
                    findings.append({
                        "id": "recon-security-txt-no-contact",
                        "title": "security.txt missing Contact field",
                        "severity": "low",
                        "category": "Recon",
                        "detail": "security.txt exists but has no Contact field.",
                        "fix": "Add a Contact: line with a security email or URL.",
                        "phase": "Reconnaissance",
                        "owasp": "A05:2021 Security Misconfiguration",
                    })
                else:
                    findings.append({
                        "id": "recon-security-txt",
                        "title": "security.txt present",
                        "severity": "info",
                        "category": "Recon",
                        "detail": "Contact field present.",
                        "fix": "Keep security.txt up to date.",
                        "phase": "Reconnaissance",
                        "owasp": "A05:2021 Security Misconfiguration",
                    })
                break
            sleep(0.05)

        # DKIM selector hints (cheap DNS TXT checks).
        dkim_found = []
        for sel in ("default", "google", "selector1", "selector2", "k1", "mail"):
            try:
                import dns.resolver
                answers = dns.resolver.resolve(f"{sel}._domainkey.{domain}", "TXT", lifetime=4)
                dkim_found.append(sel)
            except Exception:
                pass
        if dkim_found:
            findings.append({
                "id": "recon-dkim-found",
                "title": "DKIM selector(s) found",
                "severity": "info",
                "category": "Recon",
                "detail": "Selectors: " + ", ".join(dkim_found),
                "fix": "Keep DKIM keys rotated and protected.",
                "phase": "Reconnaissance",
                "owasp": "A05:2021 Security Misconfiguration",
            })
        else:
            findings.append({
                "id": "recon-dkim-none",
                "title": "No common DKIM selector found",
                "severity": "low",
                "category": "Recon",
                "detail": "Checked common selectors; none responded.",
                "fix": "Publish a DKIM TXT record for your mail provider.",
                "phase": "Reconnaissance",
                "owasp": "A05:2021 Security Misconfiguration",
            })

        # Common paths probe
        common_paths = ["/admin", "/login", "/wp-admin", "/wp-login.php", "/phpmyadmin",
                        "/.git/HEAD", "/.env", "/api", "/swagger", "/swagger-ui.html",
                        "/openapi.json", "/adminer.php", "/config.php"]
        found_paths = []
        for pth in common_paths:
            for base in (base_https, base_http):
                r = _fetch(c, base + pth)
                if r is not None and r.status_code in (200, 301, 302, 401, 403):
                    found_paths.append({"path": pth, "status": r.status_code, "base": base})
                    break
                sleep(0.02)
        result["paths"] = found_paths

    result["tech"] = tech

    # Findings from tech detection.
    if tech:
        findings.append({
            "id": "recon-tech",
            "title": "Technology stack detected",
            "severity": "info",
            "category": "Recon",
            "detail": "Detected: " + ", ".join(tech[:12]),
            "fix": "Version disclosure can help attackers. Hide server and framework version headers where possible.",
            "phase": "Reconnaissance",
            "owasp": "A05:2021 Security Misconfiguration",
        })
    # Version disclosure in server header.
    server = headers.get("server", "")
    if server and any(ch.isdigit() for ch in server):
        findings.append({
            "id": "recon-server-version",
            "title": "Server header discloses version",
            "severity": "low",
            "category": "Recon",
            "detail": f"Server: {server}",
            "fix": "Hide or simplify the Server header in your web server config.",
            "phase": "Reconnaissance",
            "owasp": "A05:2021 Security Misconfiguration",
        })
    xpb = headers.get("x-powered-by", "")
    if xpb:
        findings.append({
            "id": "recon-powered-by",
            "title": "X-Powered-By header discloses framework",
            "severity": "low",
            "category": "Recon",
            "detail": f"X-Powered-By: {xpb}",
            "fix": "Remove the X-Powered-By header.",
            "phase": "Reconnaissance",
            "owasp": "A05:2021 Security Misconfiguration",
        })
    # Exposed admin paths.
    risky = [p for p in found_paths if p["path"] in ("/admin", "/phpmyadmin", "/adminer.php", "/.git/HEAD", "/.env")]
    if risky:
        findings.append({
            "id": "recon-sensitive-paths",
            "title": "Sensitive paths are reachable",
            "severity": "medium",
            "category": "Recon",
            "detail": "Reachable: " + ", ".join(p["path"] + " (" + str(p["status"]) + ")" for p in risky),
            "fix": "Restrict these paths with authentication or remove them from production.",
            "phase": "Reconnaissance",
            "owasp": "A01:2021 Broken Access Control",
        })
    # WAF fingerprint.
    waf = detect_waf(headers, html)
    result["waf"] = waf
    if waf:
        findings.append({
            "id": "recon-waf",
            "title": f"Web application firewall detected: {waf}",
            "severity": "info",
            "category": "Recon",
            "detail": f"Responses indicate {waf}.",
            "fix": "WAFs reduce risk but do not replace secure code.",
            "phase": "Reconnaissance",
            "owasp": "A05:2021 Security Misconfiguration",
        })

    result["findings"] = findings
    return result
