"""Subdomain takeover checks: CNAME chains pointing at unclaimed cloud/SaaS targets."""

import json
import socket
from urllib.parse import urlparse

import dns.resolver
import httpx

from .utils import sleep


CLOUD_TARGETS = [
    ("s3.amazonaws.com", "NoSuchBucket", "Amazon S3"),
    ("s3-website", "NoSuchBucket", "Amazon S3 website"),
    ("github.io", "There isn't a GitHub Pages site here", "GitHub Pages"),
    ("herokuapp.com", "No such app", "Heroku"),
    ("azurewebsites.net", "404 Web Site not found", "Azure App Service"),
    ("cloudfront.net", "Bad request", "CloudFront"),
    ("netlify.app", "Not Found", "Netlify"),
    ("netlify.com", "Not Found", "Netlify"),
    ("vercel.app", "404: NOT_FOUND", "Vercel"),
    ("surge.sh", "project not found", "Surge"),
    ("bitbucket.io", "Repository not found", "Bitbucket"),
    ("fastly.net", "Fastly error", "Fastly"),
    ("shopify.com", "Sorry, this shop is currently unavailable", "Shopify"),
    ("tumblr.com", "There's nothing here", "Tumblr"),
    ("ghost.io", "Site not found", "Ghost"),
    ("wordpress.com", "Do you want to register", "WordPress.com"),
    ("pantheonsite.io", "404 error unknown site", "Pantheon"),
    ("fly.dev", "404 Not Found", "Fly.io"),
]


def _f(fid, title, sev, detail, fix, **kw):
    return {"id": fid, "title": title, "severity": sev, "category": "Subdomain takeover",
            "detail": detail, "fix": fix, "phase": "Subdomain takeover",
            "risk": {"critical": "Critical issue.", "high": "High risk.", "medium": "Medium risk.",
                     "low": "Low risk.", "info": "Informational."}.get(sev, "Review."),
            "confidence": kw.pop("confidence", 0.6),
            "evidence": kw.pop("evidence", detail[:200]), "error": False, **kw}


def _cname_chain(host):
    chain = []
    cur = host.rstrip(".")
    seen = set()
    for _ in range(12):
        if cur in seen:
            break
        seen.add(cur)
        try:
            ans = dns.resolver.resolve(cur, "CNAME", lifetime=6)
            target = str(ans[0]).rstrip(".")
            chain.append((cur, target))
            cur = target
        except Exception:
            break
    return chain


def _resolves(host):
    for rtype in ("A", "AAAA"):
        try:
            dns.resolver.resolve(host, rtype, lifetime=6)
            return True
        except Exception:
            continue
    return False


def _match_cloud(target):
    t = (target or "").lower()
    for suffix, fingerprint, name in CLOUD_TARGETS:
        if suffix in t:
            return suffix, fingerprint, name
    return None


def _collect_hosts(domain, crawled=None, subdomains=None):
    hosts = {domain}
    crawled = crawled or {}
    for u in (crawled.get("urls") or []):
        try:
            h = urlparse(u).hostname
        except Exception:
            h = None
        if h and (h == domain or h.endswith("." + domain)):
            hosts.add(h)
    for s in (subdomains or []):
        if isinstance(s, str):
            hosts.add(s)
        elif isinstance(s, dict):
            for v in s.values():
                if isinstance(v, str) and ("." in v):
                    hosts.add(v)
    return sorted(hosts)[:60]


def run_takeover_scan(domain, crawled=None, subdomains=None, auth_headers=None):
    findings = []
    auth_headers = auth_headers or {}
    hosts = _collect_hosts(domain, crawled, subdomains)
    budget = [40]
    for host in hosts:
        if budget[0] <= 0:
            break
        budget[0] -= 1
        try:
            chain = _cname_chain(host)
        except Exception:
            chain = []
        if not chain:
            continue
        final = chain[-1][1]
        chain_str = " -> ".join([a for a, _ in chain] + [final])
        matched = _match_cloud(final)
        final_resolves = _resolves(final)
        sleep(0.05)
        if matched:
            suffix, fingerprint, name = matched
            # Fetch the host to look for the unclaimed fingerprint.
            body = ""
            status = None
            for scheme in ("https", "http"):
                if budget[0] <= 0:
                    break
                budget[0] -= 1
                try:
                    with httpx.Client(timeout=8, verify=False, follow_redirects=True,
                                      headers=auth_headers) as c:
                        r = c.get(f"{scheme}://{host}/")
                        status = r.status_code
                        body = r.text or ""
                        break
                except Exception:
                    continue
                sleep(0.05)
            fingerprint_found = bool(fingerprint) and fingerprint.lower() in (body or "").lower()
            dangling = (not final_resolves) or fingerprint_found or (status is not None and status >= 400 and len((body or "").strip()) < 200)
            if dangling:
                sev = "high"
                findings.append(_f(
                    f"takeover-{host.replace('.', '-')}",
                    f"Possible subdomain takeover: {host}",
                    sev,
                    f"{host} has a CNAME chain ending at {final} ({name}), which looks unclaimed.",
                    f"Remove the dangling DNS record for {host} or claim the {name} resource.",
                    url=f"https://{host}/",
                    evidence=f"CNAME chain: {chain_str}; HTTP {status}; fingerprint '{fingerprint}' {'found' if fingerprint_found else 'not found'}",
                    confidence=0.7 if fingerprint_found else 0.5,
                ))
            else:
                # CNAME to cloud target that resolves; informational reminder.
                findings.append(_f(
                    f"takeover-cname-{host.replace('.', '-')}",
                    f"CNAME to cloud target: {host}",
                    "info",
                    f"{host} points to {final} ({name}). Confirm you own that resource.",
                    f"Verify ownership of the {name} resource behind {final}.",
                    url=f"https://{host}/",
                    evidence=f"CNAME chain: {chain_str}",
                    confidence=0.4,
                ))
        else:
            if not final_resolves:
                findings.append(_f(
                    f"takeover-dangling-{host.replace('.', '-')}",
                    f"Dangling CNAME record: {host}",
                    "medium",
                    f"{host} CNAMEs to {final}, which does not resolve.",
                    f"Remove or correct the CNAME record for {host}.",
                    url=f"https://{host}/",
                    evidence=f"CNAME chain: {chain_str}",
                    confidence=0.5,
                ))
    return {"findings": findings}
