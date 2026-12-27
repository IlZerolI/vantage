"""TCP port scanning with banner grab and risky service detection."""

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

from .utils import SERVICE_NAMES, RISKY_PORTS, banner_grab, redis_no_auth, sleep

# Default scan: ports 1..1024 plus common high ports (roughly top 1000).
TOP_PORTS = sorted(set(list(range(1, 1025)) + [
    1080, 1158, 1433, 1521, 1723, 2049, 2181, 2375, 2376, 3000, 3128,
    3299, 3306, 3389, 4443, 4444, 5000, 5432, 5601, 5672, 5900, 5984,
    6379, 6443, 7001, 8000, 8080, 8081, 8443, 8888, 9000, 9042, 9090,
    9200, 9300, 9418, 9999, 10000, 11211, 15672, 27017, 27018, 50000,
]))

ALL_PORTS = list(range(1, 65536))


def check_port(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def grab_banner(host: str, port: int) -> str:
    return banner_grab(host, port, timeout=2.0)


def run_ports_scan(host: str, ip: str = None, deep: bool = False,
                   progress_cb=None) -> dict:
    target = ip or host
    ports = ALL_PORTS if deep else TOP_PORTS
    results = []
    open_ports = []
    max_workers = 200 if not deep else 500
    timeout = 0.8 if not deep else 0.5

    # Concurrent scan.
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(check_port, target, p, timeout): p for p in ports}
        done = 0
        for fut in as_completed(futures):
            port = futures[fut]
            try:
                is_open = bool(fut.result(timeout=timeout + 1))
            except Exception:
                is_open = False
            if is_open:
                open_ports.append(port)
            done += 1
            if progress_cb and done % 500 == 0:
                progress_cb(f"Port scan {done}/{len(ports)}")

    open_ports.sort()
    # Banner grab on open ports (bounded).
    for port in open_ports:
        sleep(0.05)
        banner = grab_banner(target, port)
        name = SERVICE_NAMES.get(port, "unknown")
        results.append({"port": port, "name": name, "open": True, "banner": banner})

    # Include closed? Keep only open for size, but report count.
    findings = []
    for port in open_ports:
        name = SERVICE_NAMES.get(port, "unknown")
        if port in RISKY_PORTS:
            rname, sev = RISKY_PORTS[port]
            detail = f"Port {port} ({rname}) accepted a connection."
            # Redis unauth check.
            if port == 6379 and redis_no_auth(target, port):
                findings.append({
                    "id": f"port-redis-noauth-{port}",
                    "title": "Redis accepts commands without authentication",
                    "severity": "critical",
                    "category": "Ports",
                    "detail": "Port 6379 responded to PING without a password.",
                    "fix": "Enable Redis AUTH and bind to localhost or a private network.",
                    "phase": "Reconnaissance",
                    "owasp": "A05:2021 Security Misconfiguration",
                })
                continue
            findings.append({
                "id": f"port-open-{port}",
                "title": f"{rname} port {port} is open to the internet",
                "severity": sev,
                "category": "Ports",
                "detail": detail,
                "fix": f"Close port {port} or restrict it to trusted IPs with a firewall.",
                "phase": "Reconnaissance",
                "owasp": "A05:2021 Security Misconfiguration",
            })

    # Banner-based version disclosure.
    for r in results:
        b = (r.get("banner") or "").lower()
        if b and ("server:" in b or "ssh-" in b or "ftp" in b):
            # Flag only if version-like token present.
            if any(ch.isdigit() for ch in b):
                findings.append({
                    "id": f"port-banner-{r['port']}",
                    "title": f"Service banner discloses version on port {r['port']}",
                    "severity": "low",
                    "category": "Ports",
                    "detail": f"Banner: {r['banner'][:120]}",
                    "fix": "Hide version information in service banners.",
                    "phase": "Reconnaissance",
                    "owasp": "A05:2021 Security Misconfiguration",
                })

    if not open_ports:
        findings.append({
            "id": "ports-none",
            "title": "No common ports responded",
            "severity": "info",
            "category": "Ports",
            "detail": "All tested ports were closed or filtered.",
            "fix": "No action needed.",
            "phase": "Reconnaissance",
        })

    return {"ports": results, "open_count": len(open_ports), "scanned": len(ports),
            "deep": deep, "findings": findings}

COMMON_PORTS = [(p, SERVICE_NAMES.get(p, "unknown")) for p in [21,22,23,25,53,80,110,143,443,3306,3389,5432,6379,8080,8443,27017]]
