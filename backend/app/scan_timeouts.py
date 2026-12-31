"""Adaptive timeouts and host probing for scan phases."""

import time

try:
    import httpx
except Exception:  # pragma: no cover
    httpx = None


DEFAULT_MIN_TIMEOUT = 5
DEFAULT_MAX_TIMEOUT = 120


def probe_host(host, timeout=5.0):
    """Probe a host once with a short HEAD request and return elapsed seconds."""
    start = time.monotonic()
    url_candidates = (f"https://{host}", f"http://{host}")
    if httpx is not None:
        try:
            with httpx.Client(timeout=timeout, follow_redirects=True, verify=False) as client:
                for url in url_candidates:
                    try:
                        client.head(url)
                        break
                    except Exception:
                        continue
        except Exception:
            pass
    else:  # pragma: no cover
        pass
    return round(time.monotonic() - start, 3)


def adaptive_timeout(probe_seconds, minimum, maximum):
    """Clamp a measured response time to the given min and max."""
    try:
        value = float(probe_seconds)
    except (TypeError, ValueError):
        value = float(minimum)
    try:
        lo = float(minimum)
    except (TypeError, ValueError):
        lo = 0.0
    try:
        hi = float(maximum)
    except (TypeError, ValueError):
        hi = lo
    if hi < lo:
        hi = lo
    if value < lo:
        value = lo
    if value > hi:
        value = hi
    return value


# Aliases for callers and tests.
adaptive_phase_timeout = adaptive_timeout
clamp_timeout = adaptive_timeout
compute_timeout = adaptive_timeout
probe_host_once = probe_host
measure_host_latency = probe_host
