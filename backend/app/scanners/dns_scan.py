"""DNS record checks (A, MX, TXT, NS, SPF, DMARC), AXFR, SPF/DMARC explain."""

import dns.resolver
import time
import dns.query
import dns.zone
import socket

TAKEOVER_FINGERPRINTS = {
    "s3.amazonaws.com": "NoSuchBucket",
    "github.io": "There isn't a GitHub Pages site here",
    "herokuapp.com": "No such app",
    "azurewebsites.net": "404 Web Site not found",
    "cloudfront.net": "Bad request",
}


def _make_resolver(per_query_timeout: float = 2.0):
    resolver = dns.resolver.Resolver()
    resolver.timeout = per_query_timeout
    resolver.lifetime = per_query_timeout
    return resolver


_ACTIVE_RESOLVER = None
_ACTIVE_PER_QUERY_TIMEOUT = 2.0
_ACTIVE_DEADLINE = None


def _query(domain: str, rtype: str, resolver=None, per_query_timeout=None, deadline=None):
    global _ACTIVE_RESOLVER, _ACTIVE_PER_QUERY_TIMEOUT, _ACTIVE_DEADLINE
    if resolver is None:
        resolver = _ACTIVE_RESOLVER
    if per_query_timeout is None:
        per_query_timeout = _ACTIVE_PER_QUERY_TIMEOUT
    if deadline is None:
        deadline = _ACTIVE_DEADLINE
    if deadline is not None and time.monotonic() >= deadline:
        return []
    try:
        if resolver is None:
            resolver = _make_resolver(per_query_timeout)
        answers = resolver.resolve(domain, rtype)
        return [str(a) for a in answers]
    except Exception:
        try:
            if deadline is not None and time.monotonic() >= deadline:
                return []
            answers = dns.resolver.resolve(domain, rtype, lifetime=per_query_timeout)
            return [str(a) for a in answers]
        except Exception:
            return []


def _parse_spf(record: str) -> str:
    low = record.lower()
    parts = []
    if "-all" in low:
        parts.append("hard fail (-all): unauthorized senders are rejected.")
    elif "~all" in low:
        parts.append("soft fail (~all): unauthorized senders are marked but delivered.")
    elif "?all" in low:
        parts.append("neutral (?all): no enforcement.")
    elif "+all" in low:
        parts.append("pass all (+all): anyone can send as your domain (dangerous).")
    if "include:" in low:
        parts.append("uses include: for delegated senders.")
    return " ".join(parts) if parts else "SPF record present."


def _parse_dmarc(record: str) -> str:
    low = record.lower()
    parts = []
    if "p=reject" in low:
        parts.append("policy reject: spoofed mail is rejected.")
    elif "p=quarantine" in low:
        parts.append("policy quarantine: spoofed mail goes to spam.")
    elif "p=none" in low:
        parts.append("policy none: monitoring only, no enforcement.")
    if "rua=" in low:
        parts.append("aggregate reports enabled.")
    return " ".join(parts) if parts else "DMARC record present."


def _axfr_attempt(domain: str, ns_list: list, deadline=None) -> list:
    results = []
    for ns in ns_list:
        if deadline is not None and time.monotonic() >= deadline:
            break
        ns_host = ns.rstrip(".")
        try:
            # Resolve NS to IP.
            try:
                ip = socket.gethostbyname(ns_host)
            except Exception:
                continue
            z = dns.zone.from_xfr(dns.query.xfr(ip, domain, timeout=2))
            names = [str(n) for n in z.nodes.keys()]
            results.append({"ns": ns_host, "success": True, "records": len(names), "sample": names[:10]})
        except Exception as e:
            results.append({"ns": ns_host, "success": False, "error": str(e)[:120]})
    return results


def run_dns_scan(domain: str, resolver=None, per_query_timeout: float = 2.0,
                total_budget: float = 12.0) -> dict:
    if resolver is None:
        resolver = _make_resolver(per_query_timeout)
    start = time.monotonic()
    deadline = start + total_budget
    global _ACTIVE_RESOLVER, _ACTIVE_PER_QUERY_TIMEOUT, _ACTIVE_DEADLINE
    _ACTIVE_RESOLVER = resolver
    _ACTIVE_PER_QUERY_TIMEOUT = per_query_timeout
    _ACTIVE_DEADLINE = deadline
    result = {
        "A": _query(domain, "A"),
        "MX": _query(domain, "MX"),
        "TXT": _query(domain, "TXT"),
        "NS": _query(domain, "NS"),
        "AAAA": _query(domain, "AAAA"),
        "CNAME": _query(domain, "CNAME"),
    }
    spf = [t for t in result["TXT"] if "v=spf1" in t.lower()]
    result["spf"] = spf
    result["dmarc"] = _query(f"_dmarc.{domain}", "TXT")
    result["spf_explain"] = _parse_spf(spf[0]) if spf else ""
    dmarc_recs = [t for t in result["dmarc"] if "v=dmarc1" in t.lower()]
    result["dmarc_explain"] = _parse_dmarc(dmarc_recs[0]) if dmarc_recs else ""

    # AXFR attempt.
    result["axfr"] = _axfr_attempt(domain, result["NS"])

    findings = []

    if not result["A"] and not result["AAAA"]:
        findings.append({
            "id": "dns-no-a",
            "title": "No A or AAAA record found",
            "severity": "medium",
            "category": "DNS",
            "detail": "The domain does not resolve to an IP address.",
            "fix": "Check your DNS settings and make sure the domain points to your server.",
            "phase": "Reconnaissance",
            "owasp": "A05:2021 Security Misconfiguration",
        })
    if not spf:
        findings.append({
            "id": "dns-no-spf",
            "title": "Missing SPF record",
            "severity": "medium",
            "category": "DNS",
            "detail": "No SPF TXT record was found. Attackers can spoof email from your domain.",
            "fix": "Add a TXT record starting with v=spf1 listing your mail senders, ending in -all.",
            "phase": "Reconnaissance",
            "owasp": "A05:2021 Security Misconfiguration",
        })
    else:
        # Flag dangerous +all.
        if "+all" in " ".join(spf).lower():
            findings.append({
                "id": "dns-spf-plusall",
                "title": "SPF uses +all (anyone can send)",
                "severity": "high",
                "category": "DNS",
                "detail": "SPF record ends with +all, allowing any server to send mail as your domain.",
                "fix": "Change +all to -all.",
                "phase": "Reconnaissance",
                "owasp": "A05:2021 Security Misconfiguration",
            })
    dmarc_recs = [t for t in result["dmarc"] if "v=dmarc1" in t.lower()]
    if not dmarc_recs:
        findings.append({
            "id": "dns-no-dmarc",
            "title": "Missing DMARC record",
            "severity": "medium",
            "category": "DNS",
            "detail": "No DMARC record found at _dmarc." + domain,
            "fix": "Add a TXT record at _dmarc with v=DMARC1 and a policy of at least p=quarantine.",
            "phase": "Reconnaissance",
            "owasp": "A05:2021 Security Misconfiguration",
        })
    else:
        joined = " ".join(dmarc_recs).lower()
        if "p=none" in joined:
            findings.append({
                "id": "dns-dmarc-none",
                "title": "DMARC policy is set to none",
                "severity": "low",
                "category": "DNS",
                "detail": "DMARC exists but does not enforce anything (p=none).",
                "fix": "Change the DMARC policy to p=quarantine or p=reject once you are ready.",
                "phase": "Reconnaissance",
                "owasp": "A05:2021 Security Misconfiguration",
            })

    # DNSSEC: check for DNSKEY/RRSIG.
    dnskey = _query(domain, "DNSKEY")
    rrsig = _query(domain, "RRSIG")
    result["dnskey"] = dnskey
    result["caa"] = _query(domain, "CAA")
    result["ns_provider"] = ""
    # Nameserver provider guess.
    ns_joined = " ".join(result.get("NS", [])).lower()
    provider = ""
    for name, label in (("cloudflare", "Cloudflare"), ("awsdns", "Amazon Route 53"),
                        ("domaincontrol", "GoDaddy"), ("registrar-servers", "Namecheap"),
                        ("ns1.", "Generic")):
        if name in ns_joined:
            provider = label
            break
    result["ns_provider"] = provider

    if not dnskey:
        findings.append({
            "id": "dns-no-dnssec",
            "title": "DNSSEC is not enabled",
            "severity": "low",
            "category": "DNS",
            "detail": "No DNSKEY record found. The domain is not signed.",
            "fix": "Enable DNSSEC at your registrar and DNS host.",
            "phase": "Reconnaissance",
            "owasp": "A05:2021 Security Misconfiguration",
        })
    # CAA records.
    if not result["caa"]:
        findings.append({
            "id": "dns-no-caa",
            "title": "No CAA record",
            "severity": "low",
            "category": "DNS",
            "detail": "No CAA record restricts which CAs can issue certificates for this domain.",
            "fix": "Add a CAA record listing your certificate authority.",
            "phase": "Reconnaissance",
            "owasp": "A05:2021 Security Misconfiguration",
        })
    # MX unexpected: just report MX hosts (info) if present.
    if result.get("MX"):
        mx_hosts = ", ".join(result["MX"])
        findings.append({
            "id": "dns-mx-info",
            "title": "MX records present",
            "severity": "info",
            "category": "DNS",
            "detail": f"Mail is routed to: {mx_hosts}.",
            "fix": "Confirm these mail servers are expected for your domain.",
            "phase": "Reconnaissance",
            "owasp": "A05:2021 Security Misconfiguration",
        })
    if provider:
        findings.append({
            "id": "dns-ns-provider",
            "title": f"Nameserver provider: {provider}",
            "severity": "info",
            "category": "DNS",
            "detail": "Nameservers: " + ", ".join(result.get("NS", [])),
            "fix": "No action needed.",
            "phase": "Reconnaissance",
            "owasp": "A05:2021 Security Misconfiguration",
        })

    # AXFR success is a critical finding.
    for a in result["axfr"]:
        if a.get("success"):
            findings.append({
                "id": f"dns-axfr-{a['ns']}",
                "title": f"DNS zone transfer allowed on {a['ns']}",
                "severity": "critical",
                "category": "DNS",
                "detail": f"AXFR returned {a.get('records')} records from {a['ns']}.",
                "fix": "Disable zone transfers (AXFR) to untrusted hosts on your nameserver.",
                "phase": "Reconnaissance",
                "owasp": "A05:2021 Security Misconfiguration",
            })

    result["findings"] = findings
    return result
