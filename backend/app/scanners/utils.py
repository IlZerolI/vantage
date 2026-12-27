"""Shared helpers for pentest scanners."""

import time
import socket
from urllib.parse import urlparse


def sleep(seconds: float = 0.05):
    try:
        time.sleep(seconds)
    except Exception:
        pass


def safe_get(client, url, **kwargs):
    try:
        return client.get(url, **kwargs)
    except Exception:
        return None


def extract_host(url: str) -> str:
    try:
        return urlparse(url).hostname or ""
    except Exception:
        return ""


def banner_grab(host: str, port: int, timeout: float = 2.0) -> str:
    """Grab a service banner without sending destructive data."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            # For HTTP-like ports, send a minimal HEAD request.
            if port in (80, 8080, 8000, 8888, 8443, 443):
                try:
                    s.sendall(b"HEAD / HTTP/1.0\r\nHost: x\r\n\r\n")
                except Exception:
                    pass
            try:
                data = s.recv(512)
            except Exception:
                data = b""
            text = data.decode("utf-8", "ignore").strip()
            # Keep first line or first 200 chars.
            if "\r\n" in text:
                text = text.split("\r\n", 1)[0]
            return text[:200]
    except Exception:
        return ""


RISKY_PORTS = {
    21: ("FTP", "high"),
    23: ("Telnet", "high"),
    445: ("SMB", "high"),
    3389: ("RDP", "high"),
    3306: ("MySQL", "medium"),
    5432: ("PostgreSQL", "medium"),
    6379: ("Redis", "high"),
    27017: ("MongoDB", "high"),
    11211: ("Memcached", "medium"),
}

SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP alt", 8443: "HTTPS alt", 27017: "MongoDB", 11211: "Memcached",
    9200: "Elasticsearch", 6379: "Redis", 5984: "CouchDB", 2375: "Docker",
    2376: "Docker TLS",
}


def redis_no_auth(host: str, port: int = 6379, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(b"PING\r\n")
            data = s.recv(64)
            return b"+PONG" in data
    except Exception:
        return False
