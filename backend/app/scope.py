"""Scope and permission guard for Vantage engagements.

A scope file is one JSON file per engagement. It lists the hosts that may be
tested, the ports that may be touched, the check classes that are allowed, the
confirmation text the operator accepted, and an expiry time. Nothing runs without
a valid, unexpired scope file.
"""

import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from .consent import is_private_ip


class ScopeError(Exception):
    """Raised when a scope file is missing, expired or invalid."""


REQUIRED_KEYS = ("target_hosts", "allowed_ports", "allowed_checks", "confirmation", "expires_at")


def _parse_time(value: str) -> datetime:
    # Accept ISO 8601 with or without a trailing Z.
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def load_scope(path) -> Dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        raise ScopeError(f"Scope file not found: {p}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise ScopeError(f"Scope file is not valid JSON: {e}") from e
    if not isinstance(data, dict):
        raise ScopeError("Scope file must contain a JSON object.")
    for key in REQUIRED_KEYS:
        if key not in data:
            raise ScopeError(f"Scope file is missing required key: {key}")
    if not isinstance(data["target_hosts"], list) or not data["target_hosts"]:
        raise ScopeError("target_hosts must be a non-empty list.")
    if not isinstance(data["allowed_ports"], list):
        raise ScopeError("allowed_ports must be a list.")
    if not isinstance(data["allowed_checks"], list):
        raise ScopeError("allowed_checks must be a list.")
    if not isinstance(data["confirmation"], str) or not data["confirmation"].strip():
        raise ScopeError("confirmation must be a non-empty string.")
    try:
        expiry = _parse_time(data["expires_at"])
    except ValueError as e:
        raise ScopeError(f"expires_at is not a valid time: {e}") from e
    if datetime.now(timezone.utc) >= expiry:
        raise ScopeError("Scope file has expired.")
    data["_expiry"] = expiry
    data["_path"] = str(p)
    return data


def in_scope_host(scope: Dict[str, Any], host: str) -> bool:
    host = (host or "").strip().lower()
    if not host:
        return False
    allowed = [h.strip().lower() for h in scope.get("target_hosts", [])]
    if host not in allowed:
        return False
    # Refuse private or link-local addresses unless they were explicitly listed.
    if _is_private_host(host) and host not in allowed:
        return False
    return True


def _is_private_host(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
        return bool(ip.is_private or ip.is_loopback or ip.is_link_local
                   or ip.is_reserved or ip.is_multicast or ip.is_unspecified)
    except ValueError:
        # Hostname: resolve and check resolved IPs.
        import socket
        try:
            infos = socket.getaddrinfo(host, None)
        except socket.gaierror:
            return False
        for info in infos:
            ip_str = info[4][0]
            try:
                ip = ipaddress.ip_address(ip_str)
                if ip.is_private or ip.is_loopback or ip.is_link_local:
                    return True
            except ValueError:
                continue
        return False


def in_scope_port(scope: Dict[str, Any], port: int) -> bool:
    ports = scope.get("allowed_ports", [])
    if "*" in ports:
        return True
    return int(port) in [int(p) for p in ports]


def check_allowed(scope: Dict[str, Any], check_id: str, intrusive: bool = False) -> bool:
    allowed = [c.strip().lower() for c in scope.get("allowed_checks", [])]
    if check_id.strip().lower() not in allowed:
        return False
    if intrusive:
        if not scope.get("intrusive_checks", False):
            return False
        if not scope.get("confirmed_ownership", False):
            return False
    return True


def is_destructive(check_id: str) -> bool:
    destructive = {"exploit", "payload", "bruteforce", "credential_stuffing", "data_modify"}
    return check_id.strip().lower() in destructive


def refuse_if_destructive(check_id: str) -> None:
    if is_destructive(check_id):
        raise ScopeError(f"Destructive check refused: {check_id}")
