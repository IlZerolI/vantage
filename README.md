# Vantage

A web pentest tool that scans a domain you own and draws what the internet can already see about it as a 3D map. Each finding is a node colored by severity. Click a node to see the detail and a plain-English fix.

Only scan domains you own or have written permission to test. The backend refuses private and internal addresses.

## What it checks

Reconnaissance:
- DNS records (A, MX, TXT, NS, AAAA, CAA, DNSKEY) plus SPF and DMARC
- DNSSEC presence, CAA records, MX routing summary, nameserver provider
- Subdomains from certificate transparency (crt.sh)
- Web tech detection (server, framework, language, CMS) from headers, HTML, cookies, common paths
- robots.txt (sensitive paths) and sitemap.xml (URL count)
- security.txt presence and Contact field
- TCP port scan (top 1000 by default, optional all 65535) with banner grab
- Risky exposed services (RDP, SMB, FTP, Telnet, databases, Redis without auth)

TLS audit:
- Certificate chain, expiry in days (warning under 30), issuer, key size
- Protocol versions (TLS 1.0/1.1/1.2/1.3)
- Weak ciphers and weak key sizes
- HSTS (via headers)

Web configuration:
- Missing or weak security headers with exact values
- HSTS max-age and includeSubDomains
- HTTP/2 or newer, HTTP/3 advertisement, mixed content, Subresource Integrity
- CSP weaknesses (unsafe-inline, unsafe-eval, wildcards)
- Cookie flags (Secure, HttpOnly, SameSite) with summary
- CORS misconfiguration
- HTTP methods (TRACE, PUT, DELETE)
- Directory listing
- Exposed sensitive files (.git, .env, backups)
- Security headers grade A-F
- Cache-Control and compression hints
- Redirect and rate-limit hints
- Version disclosure mapped to CVEs via NVD (best effort)

Active (safe, bounded):
- Error-based and time-based SQL injection probes
- Reflected XSS probes
- Open redirect probes
- Local file inclusion probes
- SSRF parameter detection (internal ranges blocked)
- CSRF token presence on forms

Optional: public GitHub secret exposure.

## Demo

A scan of a domain you own shows:

- A 3D map of findings, each node colored by severity (critical, high, medium, low, info).
- A list of findings with title, detail, evidence, confidence and a plain fix.
- Phase timings and any phases that were skipped, with reasons.
- DNS, subdomain, TLS, header, port, recon, web config, active, deep, takeover and GitHub results.
- A risk score and counts by severity.

## Start

Backend (terminal 1):

    cd backend
    .venv/Scripts/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

Frontend (terminal 2):

    cd frontend
    npm run dev

Then open http://localhost:5173

Or run start.bat from the project root.

Optional: set GITHUB_TOKEN in backend/.env for higher GitHub rate limits.

## Tests

    cd backend
    .venv/Scripts/python -m pytest -q

    cd frontend
    npm run build

## Consent rule

Scans run only for domains you add and confirm you own or have permission to test. Private and internal addresses (localhost, 127.x, 10.x, 172.16-31.x, 192.168.x, link-local, metadata IPs) are rejected. Hostnames that resolve to private IPs are also rejected.
