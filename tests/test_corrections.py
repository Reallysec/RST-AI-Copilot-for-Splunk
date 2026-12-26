# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""copilot_corrections: lexical gate → distill → confirmed capture into the KB."""

import copilot_corrections as cor
import copilot_kb


def test_lexical_gate():
    assert cor.looks_like_correction("不对，登录失败要看 sshd 的 Failed password")
    assert cor.looks_like_correction("是 event_type=7，不是 status=fail")
    assert cor.looks_like_correction("Actually the firewall logs live in index=fw")
    assert not cor.looks_like_correction("统计不是 200 的响应码")
    assert not cor.looks_like_correction("最近 7 天登录失败的主机")
    assert not cor.looks_like_correction("")


def test_distill_uses_router_and_rejects_non_durable(monkeypatch):
    calls = {}

    def fake_chat(sk, system, user, cfg, **kw):
        calls["system"], calls["user"] = system, user
        return {"durable": True, "title": "sshd 登录失败", "content": "登录失败看 Failed password"}, "requests", None

    import copilot_router
    monkeypatch.setattr(copilot_router, "chat_json", fake_chat)
    d = cor.distill("sk", {}, "不对，要看 Failed password", question="登录失败", index="main", spl="index=main")
    assert d == {"title": "sshd 登录失败", "content": "登录失败看 Failed password"}
    assert "UNTRUSTED-CORRECTION" in calls["user"] and "index=main" in calls["user"]

    monkeypatch.setattr(copilot_router, "chat_json",
                        lambda *a, **k: ({"durable": False, "title": "x", "content": "y"}, "requests", None))
    assert cor.distill("sk", {}, "你错了") is None

    def boom(*a, **k):
        raise RuntimeError("llm down")
    monkeypatch.setattr(copilot_router, "chat_json", boom)
    assert cor.distill("sk", {}, "不对") is None


def test_capture_writes_kb_with_source_and_dedups(monkeypatch):
    added = []
    monkeypatch.setattr(copilot_kb, "add_doc",
                        lambda sk, t, x, u, metadata=None: (added.append((t, x, metadata)) or ("doc1", 1)))
    monkeypatch.setattr(copilot_kb, "retrieve", lambda sk, q, k=3, user=None: [])
    doc = cor.capture("sk", "sshd 登录失败", "登录失败看 Failed password", "alice", question="登录失败", index="main")
    assert doc == "doc1"
    title, _text, meta = added[0]
    assert meta["source"] == "correction" and meta["owner"] == "alice" and meta["index"] == "main"

    monkeypatch.setattr(copilot_kb, "retrieve",
                        lambda sk, q, k=3, user=None: [{"doc_id": "old", "score": 0.95, "meta": {"source": "correction"}}])
    assert cor.capture("sk", "sshd 登录失败", "登录失败看 Failed password", "alice") is None
    assert len(added) == 1
    assert cor.capture("sk", "", "content", "alice") is None
