"""Consent gate: scans run only for domains the user confirms they own."""

import ipaddress
import re
import socket
from typing import Tuple

_PRIVATE_TLDS = {".local", ".internal", ".localhost", ".test", ".example", ".invalid", ".home", ".lan"}
_BLOCKED_HOSTS = {"localhost", "127.0.0.1", "::1"}


def normalize_target(raw: str) -> str:
    s = (raw or "").strip()
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0]
    s = s.split("?", 1)[0]
    s = s.strip().rstrip(".").lower()
    if s.startswith("www."):
        s = s[4:]
    return s


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_private_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return bool(ip.is_private or ip.is_loopback or ip.is_link_local
                   or ip.is_reserved or ip.is_multicast or ip.is_unspecified)
    except ValueError:
        return True


def is_private_or_internal(host: str) -> bool:
    host = host.lower().strip()
    if host in _BLOCKED_HOSTS:
        return True
    if any(host.endswith(tld) for tld in _PRIVATE_TLDS):
        return True
    if _is_ip(host):
        return is_private_ip(host)
    if "." not in host:
        return True
    # Resolve hostnames and reject if they point at private IPs (DNS trick guard).
    try:
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            ip = info[4][0]
            if is_private_ip(ip):
                return True
    except socket.gaierror:
        # Cannot resolve; treat as not private here, scan will fail later.
        pass
    except Exception:
        pass
    return False


_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$")


def is_valid_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    if _is_ip(host):
        return True
    return bool(_HOSTNAME_RE.match(host))


def check_consent(domain: str, confirmed: bool) -> str:
    host = normalize_target(domain)
    if not host:
        raise ValueError("Domain is required.")
    if not is_valid_hostname(host):
        raise ValueError("That does not look like a valid domain.")
    if is_private_or_internal(host):
        raise ValueError("Private or internal addresses are not allowed. Only scan domains you own.")
    if not confirmed:
        raise ValueError("You must confirm you own this domain before scanning.")
    return host
