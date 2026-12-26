# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Per-user query favorites (the personal template library) in KV collection
`copilot_favorites`. One record = one saved NL query the analyst starred, so it
survives across sessions/devices (unlike the localStorage "recent queries" list)
and can be re-picked from the QueryPage empty state.

Scoping mirrors copilot_conversations: an app-shared collection (owner=nobody),
per-user isolation done by a `user` FIELD + query scope — never by KV owner
namespace. Every op is user-scoped so one analyst can't list/delete another's
favorites (no IDOR). Personal data, so the handler needs no admin capability
(same trust model as conversations delete).

Pure helpers (validation, record build, dedup key) carry no Splunk import, so
`python copilot_favorites.py` self-checks offline against a fake KV.
"""

from __future__ import annotations

COLLECTION = "copilot_favorites"
MAX_FAVORITES = 50          # per user; keeps the pill row bounded
MAX_Q_LEN = 2000
MAX_SPL_LEN = 4000
MAX_LABEL_LEN = 120


# --------------------------------------------------------------------------- #
# Pure helpers (no Splunk import — offline self-checkable)
# --------------------------------------------------------------------------- #

def _clean(text, maxlen: int) -> str:
    return (text or "").strip()[:maxlen]


def build_record(user: str, question: str, spl: str = "", label: str = "", ts: float = 0.0) -> dict:
    """Normalized favorite record. Label defaults to the question (trimmed).
    Raises ValueError if the question is empty (nothing to save)."""
    q = _clean(question, MAX_Q_LEN)
    if not q:
        raise ValueError("收藏内容不能为空（问题为空）")
    lbl = _clean(label, MAX_LABEL_LEN) or q[:MAX_LABEL_LEN]
    return {
        "user": user or "unknown",
        "ts": ts,
        "question": q,
        "spl": _clean(spl, MAX_SPL_LEN),
        "label": lbl,
    }


# --------------------------------------------------------------------------- #
# KV ops (injected KVStore; caller decides failure policy)
# --------------------------------------------------------------------------- #

def list_favorites(kv, user: str, limit: int = MAX_FAVORITES) -> list:
    """This user's favorites, newest-first. [] on any read error (best-effort;
    the empty-state pills must never break the page)."""
    try:
        rows = kv.query(COLLECTION, query={"user": user}, sort="-ts", limit=limit)
    except Exception:
        return []
    return [r for r in rows if isinstance(r, dict)]


def add_favorite(kv, user: str, question: str, spl: str = "", label: str = "", ts: float = 0.0) -> dict:
    """Save a favorite for `user`. Idempotent on (user, question): re-starring the
    same question returns the existing record instead of duplicating a pill.
    Enforces MAX_FAVORITES. Returns the stored record (with its _key)."""
    rec = build_record(user, question, spl, label, ts)
    existing = list_favorites(kv, user, limit=MAX_FAVORITES)
    for r in existing:
        if r.get("question") == rec["question"]:
            return r  # already favorited — no dup
    if len(existing) >= MAX_FAVORITES:
        raise ValueError(f"收藏已达上限 {MAX_FAVORITES}，请先删除部分收藏")
    saved = kv.insert(COLLECTION, rec)
    key = (saved or {}).get("_key") if isinstance(saved, dict) else None
    if key:
        rec["_key"] = key
    return rec


def delete_favorite(kv, user: str, fav_id: str) -> bool:
    """Delete one favorite by _key, scoped to `user` (IDOR-safe: the query filters
    on user, so passing someone else's _key deletes nothing)."""
    if not fav_id:
        return False
    try:
        kv.delete_query(COLLECTION, {"_key": fav_id, "user": user})
        return True
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# Offline self-check
# --------------------------------------------------------------------------- #

class _FakeKV:
    def __init__(self):
        self.docs = {}
        self._n = 0

    def query(self, collection, query=None, sort=None, limit=200, skip=0, fields=None):
        rows = list(self.docs.values())
        if query:
            rows = [r for r in rows if all(r.get(k) == v for k, v in query.items())]
        if sort == "-ts":
            rows.sort(key=lambda r: r.get("ts", 0), reverse=True)
        return rows[:limit]

    def insert(self, collection, doc):
        self._n += 1
        key = f"k{self._n}"
        self.docs[key] = {**doc, "_key": key}
        return {"_key": key}

    def delete_query(self, collection, query):
        for k in [k for k, r in self.docs.items()
                  if all(r.get(kk) == vv for kk, vv in query.items())]:
            self.docs.pop(k, None)


def demo():
    # ---- pure build ------------------------------------------------------
    r = build_record("alice", "  统计最近1小时事件  ", spl="index=_internal", ts=5)
    assert r["question"] == "统计最近1小时事件" and r["label"] == r["question"]
    assert r["spl"] == "index=_internal" and r["user"] == "alice"
    r2 = build_record("bob", "q", label="my label")
    assert r2["label"] == "my label"
    assert build_record("x", "q", label="L" * 500)["label"] == "L" * MAX_LABEL_LEN
    for bad in ("", "   ", None):
        try:
            build_record("x", bad)
            assert False, "expected empty reject"
        except ValueError:
            pass

    # ---- add / dedup / list / cap ---------------------------------------
    kv = _FakeKV()
    a = add_favorite(kv, "alice", "q1", spl="s1", ts=1)
    assert a["_key"] == "k1"
    add_favorite(kv, "alice", "q2", ts=2)
    # re-star q1 -> same record, no dup
    again = add_favorite(kv, "alice", "q1", spl="different", ts=3)
    assert again["_key"] == "k1" and len(kv.docs) == 2, kv.docs
    # user isolation: bob doesn't see alice's
    assert [x["question"] for x in list_favorites(kv, "alice")] == ["q2", "q1"]  # newest-first
    assert list_favorites(kv, "bob") == []

    # cap
    kv2 = _FakeKV()
    for i in range(MAX_FAVORITES):
        add_favorite(kv2, "u", f"q{i}", ts=i)
    try:
        add_favorite(kv2, "u", "overflow", ts=999)
        assert False, "expected cap reject"
    except ValueError:
        pass

    # ---- delete: IDOR-safe ----------------------------------------------
    assert delete_favorite(kv, "bob", "k1") is True   # query no-op (wrong user), but call succeeds
    assert len(kv.docs) == 2                            # nothing deleted — k1 is alice's
    assert delete_favorite(kv, "alice", "k1") is True
    assert len(kv.docs) == 1 and "k1" not in kv.docs
    assert delete_favorite(kv, "alice", "") is False

    print("copilot_favorites self-check OK")


if __name__ == "__main__":
    demo()
