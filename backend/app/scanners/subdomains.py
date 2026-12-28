"""Subdomain discovery via certificate transparency (crt.sh)."""

import httpx


def run_subdomain_scan(domain: str) -> dict:
    subs = set()
    data = []
    try:
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        with httpx.Client(timeout=10, verify=False) as c:
            r = c.get(url)
        if r.status_code == 200:
            try:
                data = r.json()
            except Exception:
                data = []
            for entry in data:
                name = entry.get("name_value", "")
                for line in name.splitlines():
                    line = line.strip().lower().lstrip("*.")
                    if line.endswith(domain) and line != domain:
                        subs.add(line)
    except Exception:
        pass
    sub_list = sorted(subs)
    findings = []

    # Subdomain takeover check: resolve CNAME and fingerprint common services.
    takeover_sigs = {
        "s3.amazonaws.com": "NoSuchBucket",
        "github.io": "There isn't a GitHub Pages site here",
        "herokuapp.com": "No such app",
        "azurewebsites.net": "404 Web Site not found",
    }
    import dns.resolver
    import httpx
    for sub in sub_list[:10]:
        try:
            cname_answers = dns.resolver.resolve(sub, "CNAME", lifetime=2)
            cname = str(cname_answers[0]).rstrip(".").lower()
        except Exception:
            continue
        matched = None
        for svc, sig in takeover_sigs.items():
            if svc in cname:
                matched = (svc, sig)
                break
        if not matched:
            continue
        svc, sig = matched
        try:
            with httpx.Client(timeout=5, verify=False) as c:
                r = c.get(f"http://{sub}")
            body = r.text or ""
            if sig.lower() in body.lower() or r.status_code in (404,):
                findings.append({
                    "id": f"subdomain-takeover-{sub}",
                    "title": f"Possible subdomain takeover: {sub}",
                    "severity": "high",
                    "category": "Subdomains",
                    "detail": f"{sub} CNAMEs to {cname} ({svc}) and shows a dangling fingerprint.",
                    "fix": "Remove the DNS record or claim the resource on the target service.",
                    "phase": "Reconnaissance",
                    "owasp": "A05:2021 Security Misconfiguration",
                })
        except Exception:
            pass
    if len(sub_list) > 20:
        findings.append({
            "id": "subdomains-many",
            "title": "Many subdomains found in certificate logs",
            "severity": "low",
            "category": "Subdomains",
            "detail": f"Found {len(sub_list)} subdomains. Each one is a possible entry point.",
            "fix": "Review the list and remove subdomains you no longer use.",
        })
    suspicious = [s for s in sub_list if any(k in s for k in ("dev", "staging", "test", "admin", "internal", "old"))]
    if suspicious:
        findings.append({
            "id": "subdomains-suspicious",
            "title": "Development or admin subdomains exposed",
            "severity": "high",
            "category": "Subdomains",
            "detail": "Found subdomains that look like dev, staging, admin or internal: " + ", ".join(suspicious[:8]),
            "fix": "Restrict or remove these subdomains, or put them behind authentication.",
        })
    return {"subdomains": sub_list, "count": len(sub_list), "findings": findings}
