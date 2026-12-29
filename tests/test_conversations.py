# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Conversation context-window trimming (token budget + turn cap) + per-user scoping."""

import json

import copilot_conversations as conv


def _rows(n, q="q", spl="spl", ts0=0):
    return [{"thread_id": "t", "question": f"{q}{i}", "spl": f"{spl}{i}", "ts": ts0 + i}
            for i in range(n)]


class TestEstimateTokens:
    def test_empty_is_zero(self):
        assert conv.estimate_tokens("") == 0

    def test_latin_roughly_quarter_of_chars(self):
        # latin ~4 chars/token (CJK codepoints cost ~1 each; see estimate_tokens).
        assert conv.estimate_tokens("a" * 30) == 7

    def test_cjk_costs_about_one_per_char(self):
        assert conv.estimate_tokens("数据外泄" * 5) == 20


class TestPriorTurnsMeta:
    def test_no_thread_returns_empty(self):
        turns, meta = conv.prior_turns_with_meta("sk", None)
        assert turns == []
        assert meta == {"available": 0, "used": 0, "dropped": 0, "truncated": False}

    def test_all_kept_under_budget(self, monkeypatch):
        monkeypatch.setattr(conv, "_query", lambda *a, **k: _rows(3))
        turns, meta = conv.prior_turns_with_meta("sk", "t", limit=6, token_budget=10000)
        assert meta["available"] == 3
        assert meta["used"] == 3
        assert meta["dropped"] == 0
        assert meta["truncated"] is False
        # oldest-first ordering preserved for the prompt
        assert [t["question"] for t in turns] == ["q0", "q1", "q2"]

    def test_turn_cap_applied(self, monkeypatch):
        monkeypatch.setattr(conv, "_query", lambda *a, **k: _rows(10))
        turns, meta = conv.prior_turns_with_meta("sk", "t", limit=6, token_budget=10_000_000)
        assert meta["available"] == 10
        assert meta["used"] == 6
        assert meta["dropped"] == 4
        assert meta["truncated"] is True
        # keeps the most RECENT 6 (q4..q9), oldest-first
        assert [t["question"] for t in turns] == [f"q{i}" for i in range(4, 10)]

    def test_token_budget_drops_oldest(self, monkeypatch):
        # Each turn ~ len("qN")+len("splN") ≈ small; force a tiny budget so only
        # the newest turns fit. Use big payloads to make the math obvious.
        big = "x" * 300  # ~100 tokens each (300//3)
        rows = [{"thread_id": "t", "question": big, "spl": big, "ts": i} for i in range(6)]
        monkeypatch.setattr(conv, "_query", lambda *a, **k: rows)
        # budget ~ 250 tokens => fits ~1 turn (each ~200 tokens q+spl)
        turns, meta = conv.prior_turns_with_meta("sk", "t", limit=6, token_budget=250)
        assert meta["available"] == 6
        assert meta["used"] >= 1
        assert meta["used"] < 6
        assert meta["dropped"] == meta["available"] - meta["used"]
        assert meta["truncated"] is True

    def test_newest_always_kept_even_if_over_budget(self, monkeypatch):
        rows = [{"thread_id": "t", "question": "x" * 9000, "spl": "y" * 9000, "ts": i}
                for i in range(3)]
        monkeypatch.setattr(conv, "_query", lambda *a, **k: rows)
        turns, meta = conv.prior_turns_with_meta("sk", "t", limit=6, token_budget=10)
        # even though one turn blows the budget, the newest is still retained
        assert meta["used"] == 1
        assert turns[0]["question"] == "x" * 9000

    def test_turns_without_spl_count_rows_without_question_do_not(self, monkeypatch):
        rows = [{"thread_id": "t", "question": "a", "spl": "", "ts": 0},  # a troubleshooting turn
                {"thread_id": "t", "question": "b", "spl": "real", "ts": 1}, {"thread_id": "t", "ts": 2}]
        monkeypatch.setattr(conv, "_query", lambda *a, **k: rows)
        turns, meta = conv.prior_turns_with_meta("sk", "t")
        assert meta["available"] == 2
        assert [t["question"] for t in turns] == ["a", "b"]


class TestUserScopingReachesTheStore:
    """Every other test here monkeypatches `conv._query` wholesale — which sits
    ABOVE the security boundary being relied on. The user predicate lives in the
    query dict those tests throw away, so the suite could not tell the difference
    between correct scoping and no scoping at all (mutation testing confirmed:
    replacing `{"user": user}` with a match-everything filter broke nothing).

    These mock one level lower, at the real transport, and assert the predicate
    that actually reaches the KV store.
    """

    def _capture(self, monkeypatch):
        seen = []

        def fake_request(*a, **k):
            seen.append(json.loads(k["getargs"]["query"]))
            return None, "[]"

        monkeypatch.setattr(conv.rest, "simpleRequest", fake_request)
        return seen

    def test_list_threads_is_scoped_to_the_caller(self, monkeypatch):
        seen = self._capture(monkeypatch)
        conv.list_threads("sk", "alice")
        assert seen, "no KV query was issued"
        assert seen[0].get("user") == "alice", (
            f"thread listing was not scoped to the caller: {seen[0]}")

    def test_get_thread_is_scoped_to_the_caller_not_just_the_thread_id(self, monkeypatch):
        seen = self._capture(monkeypatch)
        conv.get_thread("sk", "t-123", "alice")
        assert seen, "no KV query was issued"
        q = seen[0]
        assert q.get("thread_id") == "t-123"
        assert q.get("user") == "alice", (
            f"thread fetch keyed on thread_id alone — any user could read it: {q}")

    def test_prior_turns_is_scoped_to_the_caller(self, monkeypatch):
        seen = self._capture(monkeypatch)
        conv.prior_turns_with_meta("sk", "t-123", user="alice")
        assert seen, "no KV query was issued"
        assert seen[0].get("user") == "alice", (
            f"prompt history was not scoped to the caller: {seen[0]}")
