# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""copilot_solutions: validated (question, index, SPL) examples as few-shot."""

import copilot_solutions as sol


class _KV:
    """In-memory stand-in for the four KV helpers."""

    def __init__(self):
        self.rows = {}

    def install(self, monkeypatch):
        monkeypatch.setattr(sol, "_kv_query", lambda sk, q, limit=2000: [
            dict(r, _key=k) for k, r in self.rows.items()
            if all(r.get(f) == v for f, v in q.items())])
        monkeypatch.setattr(sol, "_kv_get", lambda sk, k: dict(self.rows[k], _key=k) if k in self.rows else None)
        monkeypatch.setattr(sol, "_kv_put", lambda sk, k, d: self.rows.__setitem__(k, dict(d)))
        monkeypatch.setattr(sol, "_kv_delete", lambda sk, k: self.rows.pop(k))
        monkeypatch.setattr(sol, "_embed_one", lambda sk, t: None)
        return self


def test_record_requires_rows_and_is_idempotent(monkeypatch):
    kv = _KV().install(monkeypatch)
    assert sol.record("sk", "最近 30 天登录失败", "main", "index=main x", 0, "u") is None
    k1 = sol.record("sk", "最近 30 天登录失败", "main", "index=main x", 5, "u")
    k2 = sol.record("sk", "最近30天登录失败。", "main", "index=main y", 9, "u")
    assert k1 == k2 and len(kv.rows) == 1
    assert kv.rows[k1]["spl"] == "index=main y" and kv.rows[k1]["hits"] == 9


def test_similar_respects_index_cooldown_and_rejection(monkeypatch):
    kv = _KV().install(monkeypatch)
    old = {"question": "最近30天登录失败的事件", "index": "main", "spl": "index=main a", "created_at": 1,
           "rejected": False, "enabled": True}
    kv.rows["a"] = dict(old)
    kv.rows["b"] = dict(old, index="other")                       # other index
    kv.rows["c"] = dict(old, created_at=10 ** 12)                  # inside cooldown
    kv.rows["d"] = dict(old, rejected=True)                        # thumbs-down
    kv.rows["e"] = dict(old, question="磁盘使用率最高的主机")       # unrelated
    got = sol.similar("sk", "最近 30 天登录失败事件", "main", "u", {"min_sim": "0.25"})
    assert [g["key"] for g in got] == ["a"]
    assert kv.rows["a"]["use_count"] == 1 and kv.rows["a"]["last_used"] > 0


def test_demote_and_toggle(monkeypatch):
    kv = _KV().install(monkeypatch)
    k = sol.record("sk", "q", "main", "index=main", 3, "u")
    assert sol.demote("sk", "q", "main", "u", "thumbs_down") == 1
    assert kv.rows[k]["rejected"] is True
    assert sol.list_all("sk")[0]["enabled"] is False
    assert sol.set_enabled("sk", k, True) and kv.rows[k]["rejected"] is False
    assert sol.demote("sk", "nope", "main", "u", "x") == 0
    assert sol.delete("sk", k) and not kv.rows


def test_examples_block_and_prompt_injection():
    block = sol.examples_block([{"question": "q1", "index": "main", "spl": "index=main | stats count"}])
    assert "[示例 1]" in block and "index=main | stats count" in block
    from copilot_prompts import build_user_prompt
    p = build_user_prompt("q2", examples=[{"question": "q1", "spl": "index=main"}])
    assert p.startswith("以下是本实例上") and "问题: q2" in p


def test_conf_parses_and_falls_back():
    c = sol.conf({"min_sim": "0.4", "cooldown_s": "abc", "top_k": "2"})
    assert c["min_sim"] == 0.4 and c["cooldown_s"] == 300 and c["top_k"] == 2
