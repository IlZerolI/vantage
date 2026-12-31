import time

from app.scan_runner import _run_phase


def test_retry_records_both_attempts():
    calls = {"n": 0}

    def slow(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            time.sleep(0.2)
            return "should-not-return"
        return "ok"

    result, err, timed_out, elapsed = _run_phase("RetryTest", slow, 0.05, retry=True)
    assert result == "ok"
    assert err is None
    assert timed_out is False
    assert isinstance(elapsed, list)
    assert len(elapsed) == 2


def test_no_retry_on_success():
    result, err, timed_out, elapsed = _run_phase("Ok", lambda *a, **k: "done", 1.0, retry=True)
    assert result == "done"
    assert not isinstance(elapsed, list)
