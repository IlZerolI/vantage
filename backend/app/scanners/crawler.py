"""Bounded same-domain crawler. Collects URLs, links and form inputs."""

import re
import time
from urllib.parse import urljoin, urlparse, urldefrag
from collections import deque

import httpx

from .utils import sleep

MAX_PAGES = 30
MAX_DEPTH = 2


def _same_domain(base_host: str, url: str) -> bool:
    try:
        return urlparse(url).hostname == base_host
    except Exception:
        return False


def _normalize(url: str) -> str:
    url, _ = urldefrag(url)
    return url


def crawl(domain: str, auth_headers: dict = None, max_pages: int = MAX_PAGES,
          max_depth: int = MAX_DEPTH) -> dict:
    auth_headers = auth_headers or {}
    base = f"https://{domain}"
    # Try https then http.
    base_url = base
    host = domain
    pages = []
    visited = set()
    queue = deque()
    queue.append((base + "/", 0))
    forms_found = []  # list of {url, method, inputs, action}
    all_urls = []

    with httpx.Client(timeout=12, follow_redirects=True, verify=False,
                      headers=auth_headers) as c:
        # Determine scheme.
        try:
            r = c.get(base + "/")
            if r.status_code >= 500:
                base_url = f"http://{domain}"
        except Exception:
            base_url = f"http://{domain}"
        queue = deque()
        queue.append((base_url + "/", 0))

        while queue and len(visited) < max_pages:
            url, depth = queue.popleft()
            url = _normalize(url)
            if url in visited:
                continue
            if not _same_domain(host, url):
                continue
            visited.add(url)
            all_urls.append(url)
            try:
                r = c.get(url)
            except Exception:
                continue
            if r.status_code != 200:
                continue
            html = r.text or ""
            pages.append({"url": url, "status": r.status_code, "depth": depth})
            # Extract links.
            for m in re.finditer(r'href=["\']([^"\']+)["\']', html, re.I):
                href = m.group(1).strip()
                if not href or href.startswith("#") or href.startswith("mailto:") or href.startswith("tel:"):
                    continue
                full = _normalize(urljoin(url, href))
                if full not in visited and _same_domain(host, full):
                    if depth + 1 <= max_depth:
                        queue.append((full, depth + 1))
            # Extract forms.
            for fm in re.finditer(r'<form[^>]*>(.*?)</form>', html, re.I | re.S):
                form_html = fm.group(0)
                action_m = re.search(r'action=["\']([^"\']*)["\']', form_html, re.I)
                method_m = re.search(r'method=["\'](\w+)["\']', form_html, re.I)
                action = action_m.group(1) if action_m else ""
                method = (method_m.group(1) if method_m else "get").lower()
                action_url = _normalize(urljoin(url, action)) if action else url
                inputs = re.findall(r'<input[^>]*name=["\']([^"\']+)["\']', form_html, re.I)
                selects = re.findall(r'<select[^>]*name=["\']([^"\']+)["\']', form_html, re.I)
                textareas = re.findall(r'<textarea[^>]*name=["\']([^"\']+)["\']', form_html, re.I)
                names = inputs + selects + textareas
                forms_found.append({
                    "page": url,
                    "action": action_url,
                    "method": method,
                    "inputs": names,
                })
            sleep(0.05)

    # Collect unique parameter names across all URLs and forms.
    param_names = set()
    for u in all_urls:
        if "?" in u:
            from urllib.parse import parse_qs, urlparse as up
            for k in parse_qs(up(u).query).keys():
                param_names.add(k)
    for f in forms_found:
        for inp in f["inputs"]:
            param_names.add(inp)

    return {
        "pages": pages,
        "page_count": len(pages),
        "urls": all_urls,
        "forms": forms_found,
        "param_names": sorted(param_names),
    }
