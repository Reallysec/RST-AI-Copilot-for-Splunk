# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""In-process TTL cache for identical NL->SPL generations.

Per handler process (same model as the schema cache / circuit breaker). Keyed
by a hash of the normalized question + scope + masking mode + engine flavor, so
two analysts asking the same thing within the TTL share one LLM call — cutting
cost and latency. Bypassed for multi-turn (thread_id) and KB-augmented requests,
whose prompt context varies turn to turn."""

import hashlib
import threading
import time

_CACHE: dict = {}
_TTL = 300.0
_MAX = 256
_LOCK = threading.Lock()  # belt-and-braces. The measured model (see the block in
# copilot_ratelimit.py, produced by scripts/probe_handler_concurrency.py) is one
# request per process at a time on a single thread, so the min()-scan eviction in
# put() cannot actually race today. Kept anyway: it costs nothing and the model
# belongs to Splunk, not to us.


def _key(parts) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update((str(p) + "\x00").encode("utf-8"))
    return h.hexdigest()


def get(parts):
    """Return the cached value for `parts`, or None if absent/expired."""
    key = _key(parts)
    with _LOCK:
        entry = _CACHE.get(key)
    if entry and (time.time() - entry[0]) < _TTL:
        return entry[1]
    return None


def put(parts, value) -> None:
    key = _key(parts)
    with _LOCK:
        if len(_CACHE) >= _MAX:
            oldest = min(_CACHE, key=lambda k: _CACHE[k][0])
            _CACHE.pop(oldest, None)
        _CACHE[key] = (time.time(), value)


def clear() -> None:
    with _LOCK:
        _CACHE.clear()
