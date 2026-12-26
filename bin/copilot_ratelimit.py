# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Per-user token-bucket rate limiting (in-process, per handler process).

Protects the shared LLM quota from a single noisy user — the circuit breaker
guards backend *health*, this guards *fair share*. Token bucket: refills at
rate_per_min/60 tokens/sec up to `burst` capacity; each request costs 1 token.
rate_per_min <= 0 disables limiting. Configurable via copilot.conf [limits]."""

import threading
import time

_BUCKETS: dict = {}  # user -> (tokens, last_refill_ts)
_LOCK = threading.Lock()  # belt-and-braces, NOT load-bearing — see the measured
# model below. Kept because it costs nothing and the model is Splunk's to change.
_MAX_USERS = 4096  # bound memory: evict full (idle) buckets when we exceed this.
DEFAULT_RATE_PER_MIN = 30
DEFAULT_BURST = 10

# MEASURED handler concurrency model (scripts/probe_handler_concurrency.py,
# splunk/splunk:9.0.0, handlerpersistentmode=true). Re-run it if you doubt any
# of this; every previous comment in this repo about it was wrong.
#
#   * 14 concurrent requests -> 14 DISTINCT pids, threading.active_count()==1
#     in each. splunkd grows a pool; one request per process at a time.
#   * 6 sequential requests  -> the SAME pid and the same thread id. Idle
#     processes are reused, so in-process state DOES survive between requests.
#
# For this module: the bucket persists across a user's requests (good — it
# actually limits), but it is per PROCESS, so the effective allowance is up to
# N_pooled_processes × rate_per_min. Size limits accordingly; a hard global cap
# needs a shared store. The lock above guards nothing today: a process never
# runs two of these concurrently.


def check(user: str, rate_per_min: int = DEFAULT_RATE_PER_MIN, burst: int = DEFAULT_BURST):
    """Return (allowed: bool, retry_after_seconds: int)."""
    if rate_per_min is None or rate_per_min <= 0:
        return True, 0
    now = time.time()
    rate = rate_per_min / 60.0
    cap = max(1, burst)
    with _LOCK:
        tokens, last = _BUCKETS.get(user, (float(cap), now))
        # Clamp a backwards clock step (NTP) so refill can't go negative.
        tokens = min(cap, tokens + max(0.0, now - last) * rate)
        if tokens >= 1.0:
            _BUCKETS[user] = (tokens - 1.0, now)
            allowed, retry = True, 0
        else:
            _BUCKETS[user] = (tokens, now)
            allowed = False
            retry = int((1.0 - tokens) / rate) + 1 if rate > 0 else 60
        if len(_BUCKETS) > _MAX_USERS:
            _evict_full(cap)
    return allowed, retry


def _evict_full(cap: float) -> None:
    """Drop buckets at (near) full capacity — they're idle users whose state is
    indistinguishable from a fresh entry, so forgetting them changes nothing.
    Caller holds _LOCK."""
    for u in [u for u, (t, _) in _BUCKETS.items() if t >= cap - 1e-9]:
        _BUCKETS.pop(u, None)


def reset() -> None:
    with _LOCK:
        _BUCKETS.clear()
