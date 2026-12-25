"""Lightweight thread-safe sliding-window rate limiter."""

import threading
import time


class RateLimiter:
    def __init__(self):
        self._lock = threading.Lock()
        self._hits = {}

    def allow(self, key, max_hits, window_seconds):
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            entries = [t for t in self._hits.get(key, []) if t > cutoff]
            if len(entries) >= max_hits:
                self._hits[key] = entries
                return False
            entries.append(now)
            self._hits[key] = entries
            return True


rate_limiter = RateLimiter()
