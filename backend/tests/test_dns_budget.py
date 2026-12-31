import time

from app.scanners.dns_scan import run_dns_scan


class SlowResolver:
    timeout = 0.05
    lifetime = 0.05

    def resolve(self, *args, **kwargs):
        time.sleep(0.2)
        raise Exception("timeout")


def test_dns_budget_stops_slow_resolver():
    start = time.monotonic()
    res = run_dns_scan("example.com", resolver=SlowResolver(), per_query_timeout=0.05, total_budget=0.1)
    elapsed = time.monotonic() - start
    assert res["A"] == []
    assert res["MX"] == []
    assert elapsed < 1.0
