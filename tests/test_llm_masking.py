# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Everything sent to the LLM honours [masking] mode.

Masking happens where the data enters a prompt (callers), not in
copilot_router.chat_json: the router sees whole prompts (instructions, the
analyst's question, SPL), and content-masking those would rewrite IPs/hashes
inside SPL and re-mask already-masked values (private mode turns
``a***e@corp.com`` into ``a***e*@corp.com``). These tests pin the two paths
that used to send raw data, and that the router never re-masks a prompt.
"""
from __future__ import annotations

import copy
import json

import pytest

import copilot_noise as N
import copilot_router

STATS = {"total": 80, "fp": 60, "tp": 7, "fp_rate": 0.9, "top_subjects": [
    {"field": "src", "value": "10.0.0.5", "count": 50, "fp": 40},
    {"field": "user", "value": "alice", "count": 20, "fp": 15},
    {"field": "sender", "value": "alice@corp.com", "count": 10, "fp": 5},
]}


def _values(stats):
    return [s["value"] for s in stats["top_subjects"]]


def test_mask_stats_masks_subjects_by_their_field():
    raw = copy.deepcopy(STATS)
    safe = N.mask_stats(raw, "cloud")
    assert _values(safe) == ["10.0.0.x", "a***e", "***@corp.com"]
    assert safe["total"] == 80 and safe["top_subjects"][0]["count"] == 50
    assert raw == STATS  # the UI's copy is untouched


def test_mask_stats_single_pass_no_double_mangle():
    # private-mode email masking is not idempotent; mask_stats must mask the
    # ORIGINAL value once, not the content-masked one again.
    assert _values(N.mask_stats(STATS, "private"))[2] == "a***e@corp.com"
    assert N.mask_stats(STATS, "airgapped") == STATS


def test_mask_stats_tolerates_junk_client_json():
    assert N.mask_stats({"top_subjects": ["10.1.2.3", 7, None]}, "cloud")["top_subjects"] == ["10.1.2.x", 7, None]
    assert N.mask_stats({"top_subjects": "x"}, "cloud") == {"top_subjects": "x"}


def test_noise_suggest_sends_masked_subjects(monkeypatch):
    import copilot_config
    sent = {}

    def fake_chat(sk, system, user, cfg, **k):
        sent["user"], sent["mask_mode"] = user, k.get("mask_mode")
        return {"suggestions": []}, "requests", None

    monkeypatch.setattr(N, "find_saved_search", lambda sk, name: None)
    monkeypatch.setattr(copilot_config, "load_llm_config", lambda sk: {})
    monkeypatch.setattr(copilot_config, "get_masking_mode", lambda sk: "cloud")
    monkeypatch.setattr(copilot_router, "chat_json", fake_chat)
    N.suggest("sk", "SSH brute", copy.deepcopy(STATS), 30, "bob")
    assert "10.0.0.5" not in sent["user"] and "alice" not in sent["user"]
    assert "10.0.0.x" in sent["user"] and "a***e" in sent["user"]
    assert sent["mask_mode"] == "cloud"


def test_platform_interpret_sends_masked_report(monkeypatch):
    import copilot_platform_handler as h
    seen = {}

    def fake_chat(sk, system, user, cfg, **k):
        seen["user"], seen["mask_mode"] = user, k.get("mask_mode")
        return {"conclusion": "ok", "actions": []}, "requests", None

    monkeypatch.setattr(h.platform_ops_core, "PLATFORM_INTERPRET_SYSTEM_PROMPT", "sys")
    monkeypatch.setattr(h.platform_ops_core, "build_platform_interpret_prompt",
                        lambda report, refs: json.dumps(report, ensure_ascii=False))
    monkeypatch.setattr(h, "load_llm_config", lambda sk: {})
    monkeypatch.setattr(h, "get_masking_mode", lambda sk: "cloud")
    monkeypatch.setattr(h, "audit_record", lambda *a, **k: None)
    monkeypatch.setattr(h.copilot_router, "chat_json", fake_chat)

    class H(h.CopilotPlatformHandler):
        def __init__(self): self.userName = "admin"
        def _arg(self, key, default=None): return default

    report = {"verdict": "fail", "checks": [{"id": "splunkd_health", "verdict": "fail",
              "summary": "peer 192.168.7.21 unreachable", "detail": {"user": "svc_splunk"}}]}
    raw = copy.deepcopy(report)
    reading = H()._interpret("sk", "admin", report, [], 0.0)
    assert reading["degraded"] is False
    assert "192.168.7.21" not in seen["user"] and "svc_splunk" not in seen["user"]
    assert "192.168.7.x" in seen["user"] and seen["mask_mode"] == "cloud"
    assert report == raw  # the report returned to the UI stays raw


@pytest.mark.parametrize("licensed,deep,engine,tools,can_dig", [
    (True, "1", "agentic", True, False),    # searched by itself: nothing further to offer
    (True, "1", "requests", True, True),    # the agent failed, the plain answer came back
    (True, "0", "agentic", False, True),    # the page's own reading stays one call
    (False, "1", "requests", False, False),
])
def test_platform_dig_deeper_is_licensed_asked_for_and_restores_names(monkeypatch, licensed, deep, engine, tools, can_dig):
    import types

    import copilot_masking
    import copilot_platform_handler as h
    seen = {}

    def fake_chat(sk, system, user, cfg, **k):
        seen.update(k, system=system, user=user)
        token = next(w for w in user.replace('"', " ").split() if "#1" in w)
        k["trace_out"].append({"tool": "run_spl", "ok": True, "row_count": 2, "spl": f"search user={token}",
                               "evidence": [{"user": token}]})
        seen["retry"] = k["fallback_user"](k["trace_out"])
        return {"conclusion": f"caused by {token}", "actions": []}, engine, None
    monkeypatch.setattr(h, "load_llm_config", lambda sk: {})
    monkeypatch.setattr(h, "get_masking_mode", lambda sk: "cloud")
    monkeypatch.setattr(h, "audit_record", lambda *a, **k: None)
    monkeypatch.setattr(h, "agentic_tools_enabled", lambda f: True)
    monkeypatch.setattr(h.copilot_bootstrap, "agentic_available", lambda: True)
    monkeypatch.setattr(h, "try_ee", lambda name, sk: types.SimpleNamespace(available=lambda sk: licensed))
    monkeypatch.setattr(h.copilot_router, "chat_json", fake_chat)

    class H(h.CopilotPlatformHandler):
        def __init__(self): self.userName = "admin"
        def _arg(self, key, default=None): return deep if key == "deep" else default
    try:
        reading = H()._interpret("sk", "admin", {"verdict": "fail", "checks": [
            {"id": "x", "verdict": "fail", "summary": "s", "detail": {"user": "svc_splunk"}}]}, [], 0.0)
    finally:
        copilot_masking.end_vault()
    assert seen["tools"] is tools and (h.platform_ops_core.PLATFORM_DIG_NOTE in seen["system"]) is tools
    assert "svc_splunk" not in seen["user"] + seen["retry"] and "SEARCH" in seen["retry"]
    assert reading["conclusion"] == "caused by svc_splunk" and reading["can_dig"] is can_dig
    if engine == "agentic" and tools:
        assert "svc_splunk" in reading["tool_trace"][0]["args"]
    else:
        assert "tool_trace" not in reading


def test_router_passes_prompts_through_verbatim(monkeypatch):
    # Callers mask before building the prompt; the router must not re-mask
    # (that would double-mangle private-mode values and rewrite SPL).
    import copilot_providers
    seen = {}

    def fake_try(sk, system, user, cfg, *a, **k):
        seen["system"], seen["user"] = system, user
        return {}, "requests", None

    monkeypatch.setattr(copilot_providers, "resolve_providers", lambda sk, cfg: [dict(cfg, _provider_id="primary")])
    monkeypatch.setattr(copilot_router, "_try_one", fake_try)
    copilot_router._breakers.clear()
    prompt = 'user a***e@corp.com | search src_ip="10.0.0.5" sha=' + "a" * 40
    copilot_router.chat_json("sk", "sys", prompt, {}, mask_mode="private")
    assert seen == {"system": "sys", "user": prompt}


def test_suggest_restores_raw_subjects_in_exclusion_spl(monkeypatch):
    # The model echoes masked subjects; "a***e" in SPL is a wildcard that would
    # exclude unrelated users, so the raw value must come back before estimate/apply.
    import copilot_config
    monkeypatch.setattr(N, "find_saved_search", lambda sk, name: {"search": "index=auth fail"})
    monkeypatch.setattr(N, "estimate_reduction", lambda sk, old, new, days: {"ok": True})
    monkeypatch.setattr(copilot_config, "load_llm_config", lambda sk: {})
    monkeypatch.setattr(copilot_config, "get_masking_mode", lambda sk: "cloud")
    monkeypatch.setattr(copilot_router, "chat_json", lambda *a, **k: ({"suggestions": [
        {"kind": "exclude", "spl": 'index=auth fail NOT user="a***e" NOT src="10.0.0.x"'}]}, "requests", None))
    res, _e, _u = N.suggest("sk", "SSH brute", copy.deepcopy(STATS), 30, "bob")
    assert res["suggestions"][0]["spl"] == 'index=auth fail NOT user="alice" NOT src="10.0.0.5"'


def test_ambiguous_masked_subject_drops_the_suggestion():
    stats = {"top_subjects": [{"field": "src", "value": "10.0.0.5"}, {"field": "src", "value": "10.0.0.6"}]}
    safe = N.mask_stats(stats, "cloud")
    sugg = [{"kind": "exclude", "spl": "x NOT src=10.0.0.x"}, {"kind": "exclude", "spl": "x NOT src=other"}]
    assert N.unmask_suggestions(sugg, stats, safe) == [sugg[1]]
