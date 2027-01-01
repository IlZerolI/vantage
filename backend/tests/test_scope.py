import json
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.scope import ScopeError, load_scope, in_scope_host, in_scope_port, check_allowed, is_destructive, refuse_if_destructive


def _scope_file(tmp, **overrides):
    data = {
        "target_hosts": ["example.com"],
        "allowed_ports": [80, 443],
        "allowed_checks": ["headers", "tls"],
        "confirmation": "I own example.com",
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
    }
    data.update(overrides)
    p = Path(tmp) / "scope.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    return p


def test_load_scope_missing_file():
    with tempfile.TemporaryDirectory() as d:
        try:
            load_scope(Path(d) / "nope.json")
            assert False
        except ScopeError:
            pass


def test_load_scope_expired():
    with tempfile.TemporaryDirectory() as d:
        p = _scope_file(d, expires_at=(datetime.now(timezone.utc) - timedelta(days=1)).isoformat())
        try:
            load_scope(p)
            assert False
        except ScopeError:
            pass


def test_in_scope_host_refuses_private_unless_listed():
    with tempfile.TemporaryDirectory() as d:
        p = _scope_file(d, target_hosts=["example.com", "10.0.0.1"])
        scope = load_scope(p)
        assert in_scope_host(scope, "example.com")
        assert not in_scope_host(scope, "evil.com")
        # private IP not listed is refused
        assert not in_scope_host({"target_hosts": ["example.com"], "allowed_ports": [], "allowed_checks": [], "confirmation": "x", "expires_at": (datetime.now(timezone.utc)+timedelta(days=1)).isoformat()}, "10.0.0.1")


def test_in_scope_port():
    with tempfile.TemporaryDirectory() as d:
        scope = load_scope(_scope_file(d))
        assert in_scope_port(scope, 443)
        assert not in_scope_port(scope, 22)


def test_intrusive_blocked_by_default():
    with tempfile.TemporaryDirectory() as d:
        scope = load_scope(_scope_file(d, allowed_checks=["headers", "active"], intrusive_checks=False, confirmed_ownership=False))
        assert check_allowed(scope, "headers", intrusive=False)
        assert not check_allowed(scope, "active", intrusive=True)


def test_intrusive_allowed_when_listed_and_confirmed():
    with tempfile.TemporaryDirectory() as d:
        scope = load_scope(_scope_file(d, allowed_checks=["active"], intrusive_checks=True, confirmed_ownership=True))
        assert check_allowed(scope, "active", intrusive=True)


def test_destructive_refused():
    assert is_destructive("exploit")
    try:
        refuse_if_destructive("exploit")
        assert False
    except ScopeError:
        pass
