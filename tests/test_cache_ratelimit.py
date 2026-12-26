# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Response cache (#6) + per-user rate limit (#5) — both in-process, pure logic."""

import copilot_cache
import copilot_ratelimit


class TestCache:
    def setup_method(self):
        copilot_cache.clear()

    def test_miss_then_hit(self):
        parts = ("q", "idx", "", "cloud", "tools")
        assert copilot_cache.get(parts) is None
        copilot_cache.put(parts, {"spl": "x"})
        assert copilot_cache.get(parts) == {"spl": "x"}

    def test_different_parts_dont_collide(self):
        copilot_cache.put(("q", "a", "", "cloud", "tools"), {"v": 1})
        assert copilot_cache.get(("q", "b", "", "cloud", "tools")) is None

    def test_ttl_expiry(self, monkeypatch):
        t = {"now": 1000.0}
        monkeypatch.setattr(copilot_cache.time, "time", lambda: t["now"])
        copilot_cache.put(("q",), {"v": 1})
        assert copilot_cache.get(("q",)) == {"v": 1}
        t["now"] += copilot_cache._TTL + 1
        assert copilot_cache.get(("q",)) is None

    def test_eviction_bound(self, monkeypatch):
        monkeypatch.setattr(copilot_cache, "_MAX", 5)
        for i in range(20):
            copilot_cache.put((f"q{i}",), {"i": i})
        assert len(copilot_cache._CACHE) <= 5

    def test_concurrent_put_no_crash(self, monkeypatch):
        # pre-fix: min()-scan eviction iterating _CACHE while another thread
        # inserts raises "dictionary changed size during iteration".
        import threading
        monkeypatch.setattr(copilot_cache, "_MAX", 8)
        errors = []

        def hammer(base):
            try:
                for i in range(500):
                    copilot_cache.put((f"{base}-{i}",), {"i": i})
                    copilot_cache.get((f"{base}-{i}",))
            except Exception as e:  # RuntimeError on the race
                errors.append(e)

        ts = [threading.Thread(target=hammer, args=(b,)) for b in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        assert not errors, errors
        assert len(copilot_cache._CACHE) <= 8


class TestRateLimit:
    def setup_method(self):
        copilot_ratelimit.reset()

    def test_disabled_when_rate_zero(self):
        for _ in range(100):
            allowed, _ = copilot_ratelimit.check("u", rate_per_min=0, burst=1)
            assert allowed

    def test_burst_then_block(self):
        # burst=3 -> first 3 allowed, 4th blocked
        ok = [copilot_ratelimit.check("u", rate_per_min=60, burst=3)[0] for _ in range(4)]
        assert ok[:3] == [True, True, True]
        assert ok[3] is False

    def test_retry_after_positive_when_blocked(self):
        for _ in range(5):
            copilot_ratelimit.check("u", rate_per_min=60, burst=2)
        allowed, retry = copilot_ratelimit.check("u", rate_per_min=60, burst=2)
        assert not allowed and retry >= 1

    def test_refills_over_time(self, monkeypatch):
        t = {"now": 1000.0}
        monkeypatch.setattr(copilot_ratelimit.time, "time", lambda: t["now"])
        for _ in range(3):
            copilot_ratelimit.check("u", rate_per_min=60, burst=3)  # drain
        assert copilot_ratelimit.check("u", rate_per_min=60, burst=3)[0] is False
        t["now"] += 2  # 60/min = 1/s -> 2 tokens back
        assert copilot_ratelimit.check("u", rate_per_min=60, burst=3)[0] is True

    def test_users_isolated(self):
        for _ in range(3):
            copilot_ratelimit.check("noisy", rate_per_min=60, burst=3)
        assert copilot_ratelimit.check("noisy", rate_per_min=60, burst=3)[0] is False
        assert copilot_ratelimit.check("quiet", rate_per_min=60, burst=3)[0] is True
