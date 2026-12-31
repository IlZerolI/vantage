"""Subdomain takeover checks: CNAME chains pointing at unclaimed cloud/SaaS targets."""

import json
import socket
from urllib.parse import urlparse

import dns.resolver
import httpx

from .utils import sleep


CLOUD_TARGETS = [
    ("s3.amazonaws.com", "NoSuchBucket", "Amazon S3 bucket"),
    ("s3-website", "NoSuchBucket", "Amazon S3 website"),
    ("github.io", "There isn't a GitHub Pages site here", "GitHub Pages"),
    ("herokuapp.com", "No such app", "Heroku"),
    ("herokussl.com", "No such app", "Heroku SSL"),
    ("azurewebsites.net", "404 Web Site not found", "Azure App Service"),
    ("azureedge.net", "404 Web Site not found", "Azure CDN"),
    ("cloudapp.net", "404 Web Site not found", "Azure Cloud Service"),
    ("cloudfront.net", "Bad request", "Amazon CloudFront"),
    ("netlify.app", "Not Found", "Netlify"),
    ("netlify.com", "Not Found", "Netlify"),
    ("vercel.app", "404: NOT_FOUND", "Vercel"),
    ("vercel.com", "404: NOT_FOUND", "Vercel"),
    ("surge.sh", "project not found", "Surge"),
    ("bitbucket.io", "Repository not found", "Bitbucket Pages"),
    ("fastly.net", "Fastly error", "Fastly"),
    ("fastlylb.net", "Fastly error", "Fastly"),
    ("shopify.com", "Sorry, this shop is currently unavailable", "Shopify"),
    ("myshopify.com", "Sorry, this shop is currently unavailable", "Shopify"),
    ("tumblr.com", "There's nothing here", "Tumblr"),
    ("ghost.io", "Site unavailable", "Ghost"),
    ("ghost.org", "Site not found", "Ghost Pro"),
    ("wordpress.com", "Do you want to register", "WordPress.com"),
    ("pantheonsite.io", "404 error unknown site", "Pantheon"),
    ("fly.dev", "404 Not Found", "Fly.io"),
    ("cargo.site", "404 Not Found", "Cargo"),
    ("cargocollective.com", "404 Not Found", "Cargo Collective"),
    ("zendesk.com", "Help Center Closed", "Zendesk"),
    ("helpscoutdocs.com", "No settings were found for this company", "Help Scout"),
    ("helpjuice.com", "We could not find what you're looking for", "Helpjuice"),
    ("webflow.io", "The page you are looking for doesn't exist or has been moved", "Webflow"),
    ("squarespace.com", "No Such Account", "Squarespace"),
    ("tilda.ws", "Please renew your subscription", "Tilda"),
    ("readme.io", "Project not found", "ReadMe"),
    ("statuspage.io", "You are being redirected", "Statuspage"),
    ("elasticbeanstalk.com", "NXDOMAIN", "AWS Elastic Beanstalk"),
    ("agilecrm.com", "Sorry, this page is no longer available.", "Agile CRM"),
    ("airee.ru", "Ошибка 402. Сервис Айри.рф не оплачен", "Airee.ru"),
    ("animaapp.io", "The page you were looking for does not exist.", "Anima"),
    ("furyns.com", "404: This page could not be found.", "Gemfury"),
    ("hatenablog.com", "404 Blog is not found", "Hatena Blog"),
    ("helprace.com", "HTTP_STATUS=301", "Helprace"),
    ("youtrack.cloud", "is not a registered InCloud YouTrack", "JetBrains YouTrack"),
    ("launchrock.com", "HTTP_STATUS=500", "LaunchRock"),
    ("s.strikinglydns.com", "PAGE NOT FOUND.", "Strikingly"),
    ("surveysparrow.com", "Account not found.", "SurveySparrow"),
    ("read.uberflip.com", "The URL you've accessed does not provide a hub.", "Uberflip"),
    ("stats.uptimerobot.com", "page not found", "UptimeRobot"),
    ("worksites.net", "Hello! Sorry, but the website you’re looking for doesn't exist.", "Worksites"),
    ("trydiscourse.com", "NXDOMAIN", "Discourse"),
    ("cloudapp.azure.com", "NXDOMAIN", "Microsoft Azure"),
    ("azure-api.net", "NXDOMAIN", "Microsoft Azure API"),
    ("azurehdinsight.net", "NXDOMAIN", "Microsoft Azure HDInsight"),
    ("azurecontainer.io", "NXDOMAIN", "Microsoft Azure Container"),
    ("database.windows.net", "NXDOMAIN", "Microsoft Azure SQL"),
    ("azuredatalakestore.net", "NXDOMAIN", "Microsoft Azure Data Lake"),
    ("search.windows.net", "NXDOMAIN", "Microsoft Azure Search"),
    ("azurecr.io", "NXDOMAIN", "Microsoft Azure Container Registry"),
    ("redis.cache.windows.net", "NXDOMAIN", "Microsoft Azure Redis"),
    ("servicebus.windows.net", "NXDOMAIN", "Microsoft Azure Service Bus"),
    ("visualstudio.com", "NXDOMAIN", "Microsoft Visual Studio"),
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
            ans = dns.resolver.resolve(cur, "CNAME", lifetime=4)
            target = str(ans[0]).rstrip(".")
            chain.append((cur, target))
            cur = target
        except Exception:
            break
    return chain


def _resolves(host):
    for rtype in ("A", "AAAA"):
        try:
            dns.resolver.resolve(host, rtype, lifetime=4)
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
                    with httpx.Client(timeout=6, verify=False, follow_redirects=True,
                                      headers=auth_headers) as c:
                        r = c.get(f"{scheme}://{host}/")
                        status = r.status_code
                        body = r.text or ""
                        break
                except Exception:
                    continue
                sleep(0.05)
            if fingerprint.startswith("HTTP_STATUS="):
                try:
                    wanted_status = int(fingerprint.split("=", 1)[1])
                except ValueError:
                    wanted_status = None
                fingerprint_found = wanted_status is not None and status == wanted_status
            else:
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
                    confidence=0.8 if fingerprint_found else 0.5,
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
