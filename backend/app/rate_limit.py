"""Rate limiting with a clear cap and no burst."""

import threading
import time
from typing import Tuple


class RateLimiter:
    def __init__(self, per_host_interval: float = 1.0, per_class_interval: float = 0.5,
                 global_concurrency: int = 4):
        self.per_host_interval = per_host_interval
        self.per_class_interval = per_class_interval
        self._lock = threading.Lock()
        self._last: dict = {}
        self._sem = threading.Semaphore(global_concurrency)

    def acquire(self, host: str, job_class: str) -> None:
        self._sem.acquire()
        with self._lock:
            now = time.monotonic()
            key_host = ("host", host)
            key_class = ("class", job_class)
            wait = 0.0
            last_host = self._last.get(key_host, 0.0)
            last_class = self._last.get(key_class, 0.0)
            wait = max(wait, self.per_host_interval - (now - last_host))
            wait = max(wait, self.per_class_interval - (now - last_class))
        if wait > 0:
            time.sleep(wait)
        with self._lock:
            now = time.monotonic()
            self._last[("host", host)] = now
            self._last[("class", job_class)] = now

    def release(self) -> None:
        self._sem.release()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False
