# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Agentic retrieval trace for the investigation dialog (2.0.17).

The tool subprocess records each call (step, ms, SPL, row count, coded error,
guard refusal); the handler returns it as agentic / agentic_steps / tool_trace
— the shape InvestigationDialog already renders — and archives it with the
analysis record. The agentic_tools audit event stays metadata-only.
"""
from __future__ import annotations

import json
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(_ROOT, "bin"), os.path.join(_ROOT, "bin", "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import copilot_agent  # noqa: E402
import copilot_bootstrap  # noqa: E402
import copilot_investigate_handler as inv  # noqa: E402
import copilot_router  # noqa: E402
import test_agentic_budget as _budget  # noqa: E402

# Reuse its splunklib-stubbed tools import + single-provider router env.
tools_mod = _budget.tools_mod
FakeClient = _budget.FakeClient
_router_env = _budget._router_env


class _Ctx:
    service = None


# ------------------------------------------------------------ tool subprocess
def _capture(tools_mod, monkeypatch):
    recs = []
    monkeypatch.setattr(tools_mod, "trace_append", lambda path, tool, ok, **x: recs.append(dict(x, tool=tool, ok=ok)))
    monkeypatch.setattr(tools_mod, "_TOOL_MAX", 0)
    return recs


def test_run_spl_traces_executed_spl_rows_step_and_ms(tools_mod, monkeypatch):
    recs = _capture(tools_mod, monkeypatch)
    monkeypatch.setattr(tools_mod, "_rows", lambda ctx, q, n: [{"a": 1}] * n)
    out = json.loads(tools_mod.run_spl(_Ctx(), "index=main src_ip=10.0.0.x | stats count"))
    assert out["row_count"] == 20
    (r,) = recs
    assert r["tool"] == "run_spl" and r["ok"] is True
    assert r["spl"] == "search index=main src_ip=10.0.0.x | stats count"  # what actually ran
    assert r["row_count"] == 20 and r["truncated"] is True  # capped at RUN_SPL_CAP
    assert r["step"] == 1 and isinstance(r["ms"], int)
    # Exactly the (masked) rows the model was handed — kept for the fallback.
    assert r["evidence"] == out["rows"] and len(r["evidence"]) == 20
    assert "first 20 rows only" in out["note"]


def test_run_spl_guard_refusal_is_traced_as_refused(tools_mod, monkeypatch):
    recs = _capture(tools_mod, monkeypatch)
    tools_mod.run_spl(_Ctx(), "index=main | delete")
    (r,) = recs
    assert r["ok"] is False and r["refused"] is True
    assert r["error"].startswith("not_read_only:")
    assert r["spl"] == "index=main | delete"


def test_run_spl_refuses_a_duplicate_time_bound(tools_mod, monkeypatch):
    recs = _capture(tools_mod, monkeypatch)
    monkeypatch.setattr(tools_mod, "_rows", lambda ctx, q, n: [{"a": 1}])
    out = json.loads(tools_mod.run_spl(_Ctx(), "index=main earliest=10/12/2026 earliest=10/13/2026:11:17:50"))
    assert out["error"].startswith("refused: earliest= appears more than once") and "keeps only the last" in out["error"]
    assert "OR" not in out["error"]  # no OR in this search: no OR advice
    (r,) = recs
    assert r["refused"] is True and r["error"] == "duplicate_time_bound"
    assert r["spl"] == "index=main earliest=10/12/2026:00:00:00 earliest=10/13/2026:11:17:50"  # after the rewrite


def test_run_spl_refuses_a_time_splunk_would_reject(tools_mod, monkeypatch):
    recs = _capture(tools_mod, monkeypatch)
    monkeypatch.setattr(tools_mod, "_rows", lambda ctx, q, n: [{"a": 1}])
    out = json.loads(tools_mod.run_spl(_Ctx(), "index=main earliest=10/01/2026 2:30 PM"))
    assert out["error"].startswith("refused: earliest=10/01/2026 is not a time Splunk accepts")
    assert "10/01/2026:14:30:00" in out["error"] and "-24h@h" in out["error"]
    (r,) = recs
    assert r["refused"] is True and r["error"] == "bad_time_bound"


def test_run_spl_refuses_real_time_with_a_hint(tools_mod, monkeypatch):
    _capture(tools_mod, monkeypatch)
    out = json.loads(tools_mod.run_spl(_Ctx(), "index=main earliest=rt-5m latest=rtnow"))
    assert out["error"].startswith("refused: earliest=rt-5m") and "Real-time windows" in out["error"]


def test_run_spl_refuses_an_empty_window(tools_mod, monkeypatch):
    recs = _capture(tools_mod, monkeypatch)
    monkeypatch.setattr(tools_mod, "_rows", lambda ctx, q, n: [{"a": 1}])
    out = json.loads(tools_mod.run_spl(_Ctx(), "index=main earliest=10/12/2026 latest=10/12/2026"))
    assert out["error"].startswith("refused: earliest=10/12/2026:00:00:00 latest=10/12/2026:00:00:00 is an empty or reversed window")
    assert recs[-1]["error"] == "empty_time_window" and recs[-1]["refused"] is True
    assert "10/13/2026:00:00:00" in out["error"] and "10/12/2026:23:59:59" in out["error"]
    out = json.loads(tools_mod.run_spl(_Ctx(), "index=main earliest=10/05/2026 latest=10/05/2026"))
    assert "10/06/2026:00:00:00" in out["error"] and "10/13" not in out["error"]
    out = json.loads(tools_mod.run_spl(_Ctx(), "index=main earliest=1791727200 latest=1791727100"))
    assert "the next day's 00:00:00" in out["error"]
    ok = json.loads(tools_mod.run_spl(_Ctx(), "index=main earliest=10/12/2026 latest=10/13/2026"))
    assert "error" not in ok
    out = json.loads(tools_mod.run_spl(_Ctx(), "index=main earliest=-1h latest=-2h"))
    assert out["error"].startswith("refused: earliest=-1h latest=-2h is an empty or reversed window")
    assert "earliest=-2h latest=-1h" in out["error"] and "single day" not in out["error"]
    assert recs[-1]["error"] == "empty_time_window"
    ok = json.loads(tools_mod.run_spl(_Ctx(), "index=main earliest=-2h latest=-1h"))
    assert "error" not in ok


def test_run_spl_refuses_a_bound_inside_an_or_branch(tools_mod, monkeypatch):
    recs = _capture(tools_mod, monkeypatch)
    monkeypatch.setattr(tools_mod, "_rows", lambda ctx, q, n: [{"a": 1}])
    for spl in ("(index=wp earliest=10/12/2026:00:00:00) OR (index=wp latest=10/12/2026:00:00:00)",  # looks empty
                "(index=wp earliest=10/12/2026:00:00:00) OR (index=wp latest=10/13/2026:00:00:00)",
                "(index=wp a earliest=-24h) OR (index=wp b latest=now)",
                "(index=wp a earliest=-24h latest=now) OR (index=wp b)",
                "(index=wp a earliest=-24h) OR (index=wp b earliest=-1h)"):          # also a repeat: branch wins
        out = json.loads(tools_mod.run_spl(_Ctx(), spl))
        assert out["error"].startswith("refused: earliest= sits inside an OR or NOT group"), spl
        assert "Write the range once at the top level" in out["error"] and recs[-1]["error"] == "or_branch_time_bound"
    out = json.loads(tools_mod.run_spl(_Ctx(), "index=wp NOT (sourcetype=proxy:web earliest=-1h)"))
    assert out["error"].startswith("refused: earliest= sits inside an OR or NOT group")
    for spl in ("(index=wp sourcetype=a) OR (index=wp sourcetype=b) earliest=-24h",
                "index=wp (earliest=-24h) (latest=now) (sourcetype=a OR sourcetype=b)"):
        assert "error" not in json.loads(tools_mod.run_spl(_Ctx(), spl)), spl


def test_run_spl_search_error_is_coded(tools_mod, monkeypatch):
    recs = _capture(tools_mod, monkeypatch)

    def boom(*a):
        raise RuntimeError("Error in 'where' command: bad expression")

    monkeypatch.setattr(tools_mod, "_rows", boom)
    tools_mod.run_spl(_Ctx(), "index=main | where (")
    (r,) = recs
    assert r["error"] == "search_failed" and "bad expression" in r["message"]
    assert "refused" not in r


def test_run_spl_search_error_text_is_masked(tools_mod, monkeypatch):
    recs = _capture(tools_mod, monkeypatch)
    monkeypatch.setattr(tools_mod, "_mask_text", lambda s: s.replace("10.1.2.3", "[IP]"))

    def boom(*a):
        raise RuntimeError("Error in 'search' command: no field src=10.1.2.3")

    monkeypatch.setattr(tools_mod, "_rows", boom)
    out = json.loads(tools_mod.run_spl(_Ctx(), "index=main src=x"))
    (r,) = recs
    assert "10.1.2.3" not in r["message"] and "10.1.2.3" not in out["error"]
    assert "[IP]" in r["message"] and "[IP]" in out["error"]


# ------------------------------------------------------------------ shaping
def test_ui_trace_shape():
    calls = [
        {"tool": "list_indexes", "ok": True, "count": 4, "step": 1, "ms": 30},
        {"tool": "get_fields", "ok": True, "index": "fw", "sourcetype": "pan", "count": 12, "step": 2, "ms": 80},
        {"tool": "run_spl", "ok": True, "spl": "search index=fw", "row_count": 20, "truncated": True,
         "step": 3, "ms": 900},
        {"tool": "run_spl", "ok": False, "spl": "| foo", "error": "search_failed", "message": "bad",
         "step": 4, "ms": 5},
        {"tool": "budget", "ok": False, "calls": 9, "max": 8, "step": 9, "ms": 0},
    ]
    t = copilot_agent.ui_trace(calls)
    assert [s["tool"] for s in t] == ["list_indexes", "get_fields", "run_spl", "run_spl", "budget"]
    assert json.loads(t[1]["args"]) == {"index": "fw", "sourcetype": "pan"}  # dialog parses .index
    assert t[2]["args"] == "search index=fw" and t[2]["hit_count"] == 20 and t[2]["truncated"] is True
    assert t[2]["error"] is None and t[2]["duration_ms"] == 900 and t[2]["step"] == 3
    assert t[3]["error"] == "search_failed: bad"
    assert t[4]["refused"] is True and t[4]["error"] == "budget"


def test_ui_trace_caps_steps_and_spl():
    calls = [{"tool": "run_spl", "ok": True, "spl": "x" * 5000, "row_count": 1}] * 50
    t = copilot_agent.ui_trace(calls)
    assert len(t) == copilot_agent.UI_TRACE_MAX_STEPS
    assert len(t[0]["args"]) == copilot_agent.UI_TRACE_MAX_SPL
    # Whole worst-case trace stays far below the incident handler's 60 000-char arg.
    assert len(json.dumps(t, ensure_ascii=False)) < 30000


# -------------------------------------------------------------------- audit
def test_audit_event_is_metadata_only(monkeypatch):
    import copilot_audit

    seen = {}
    monkeypatch.setattr(copilot_audit, "record", lambda op, user, **kw: seen.update(kw, op=op))
    copilot_agent._emit_tool_trace([
        {"tool": "run_spl", "ok": False, "spl": "search secret", "error": "search_failed",
         "message": "near 'secret'", "evidence": [{"user": "alice"}], "step": 1, "ms": 12},
    ], "cloud")
    assert seen["op"] == "agentic_tools" and seen["tool_calls"] == 1
    detail = json.loads(seen["detail"])
    assert detail == [{"tool": "run_spl", "ok": False, "error": "search_failed", "step": 1, "ms": 12}]


def test_audit_refused_calls_counts_refusals_not_tool_errors(monkeypatch):
    """ES final run (2.0.17): refused_calls was one higher than the refusals in
    detail because threat_intel's egress_disabled (ran, failed) was counted.
    It counts guard refusals + budget stops — the same calls the UI marks refused."""
    import copilot_audit

    seen = {}
    monkeypatch.setattr(copilot_audit, "record", lambda op, user, **kw: seen.update(kw, op=op))
    calls = [
        {"tool": "run_spl", "ok": False, "error": "not_read_only:'map' is not allowed (read-only)",
         "refused": True, "step": 1, "ms": 0},
        {"tool": "run_spl", "ok": False, "error": "not_read_only:'map' is not allowed (read-only)",
         "refused": True, "step": 2, "ms": 0},
        {"tool": "run_spl", "ok": True, "row_count": 1, "truncated": False, "step": 3, "ms": 690},
        {"tool": "threat_intel", "ok": False, "error": "egress_disabled", "step": 4, "ms": 57},
        {"tool": "run_spl", "ok": False, "error": "search_failed", "step": 5, "ms": 30},
        {"tool": "budget", "ok": False, "calls": 13, "max": 12, "step": 6, "ms": 0},
    ]
    copilot_agent._emit_tool_trace(calls, "cloud")
    assert seen["tool_calls"] == 6 and seen["refused_calls"] == 3
    assert seen["refused_calls"] == sum(s["refused"] for s in copilot_agent.ui_trace(calls))


# ---------------------------------------------------- router + handler wiring
def test_router_hands_trace_back_from_agentic(monkeypatch):
    monkeypatch.setattr(copilot_bootstrap, "agentic_available", lambda: True)

    def agentic(sk, system, user, cfg, trace_out=None, **k):
        trace_out[:] = [{"tool": "run_spl", "ok": True}]
        return {"ok": True}

    monkeypatch.setattr(copilot_agent, "agentic_chat_json", agentic)
    calls = []
    _, engine, _ = copilot_router.chat_json("sk", "s", "u", {}, tools=True, trace_out=calls)
    assert engine == "agentic" and calls == [{"tool": "run_spl", "ok": True}]


def test_attach_trace_only_for_agentic_with_tools():
    calls = [{"tool": "run_spl", "ok": True, "spl": "search x", "row_count": 3, "step": 1, "ms": 7}]
    r = {}
    inv.attach_trace(r, "agentic", True, calls)
    assert r["agentic"] is True and r["agentic_steps"] == 1
    assert r["tool_trace"][0]["args"] == "search x" and r["tool_trace"][0]["hit_count"] == 3
    # agentic turn that made no tool calls: honest 0, no section
    r = {}
    inv.attach_trace(r, "agentic", True, [])
    assert r["agentic_steps"] == 0 and r["tool_trace"] == []
    # requests fallback: a failed agentic attempt's calls didn't produce this answer
    r = {}
    inv.attach_trace(r, "requests", True, calls)
    assert r == {}
    r = {}
    inv.attach_trace(r, "agentic", False, calls)
    assert r == {}


# ------------------------------------------- requests fallback gets evidence
def test_evidence_context_reuses_masked_run_spl_rows(monkeypatch):
    seen = []
    monkeypatch.setattr(inv, "mask_text", lambda text, mode: seen.append(mode) or text)
    calls = [
        {"tool": "list_indexes", "ok": True, "count": 3},
        {"tool": "run_spl", "ok": True, "spl": "search index=a", "evidence": [{"x": 1}]},
        {"tool": "run_spl", "ok": False, "spl": "| delete", "refused": True},
        {"tool": "run_spl", "ok": True, "spl": "search index=b", "evidence": []},
    ]
    text, n, rows = inv.evidence_context(calls, "cloud")
    assert n == 1 and rows == 1 and json.loads(text) == [{"query": "search index=a", "rows": [{"x": 1}]}]
    assert seen == ["cloud"]  # re-masked like caller-supplied context
    assert inv.evidence_context([{"tool": "list_indexes", "ok": True}], "cloud") == (None, 0, 0)


def test_evidence_context_keeps_earliest_within_cap(monkeypatch):
    monkeypatch.setattr(inv, "MAX_CONTEXT_LEN", 200)
    calls = [{"tool": "run_spl", "ok": True, "spl": f"q{i}", "evidence": [{"v": "x" * 60}]} for i in range(5)]
    text, n, rows = inv.evidence_context(calls, "airgapped")
    assert len(text) <= 200 and n == 2 and rows == 2
    assert [i["query"] for i in json.loads(text)] == ["q0", "q1"]


def _fallback_env(monkeypatch, agentic):
    import copilot_config

    fc = FakeClient()
    seen = {}

    def chat_json(system, user):
        seen["user"] = user
        return {"ok": True}

    fc.chat_json = chat_json
    monkeypatch.setattr(copilot_config, "make_client", lambda *a, **k: fc)
    monkeypatch.setattr(copilot_bootstrap, "agentic_available", lambda: True)
    monkeypatch.setattr(copilot_agent, "agentic_chat_json", agentic)
    return seen


def test_requests_fallback_uses_evidence_the_agent_gathered(monkeypatch):
    def agentic(sk, system, user, cfg, trace_out=None, **k):
        trace_out[:] = [{"tool": "run_spl", "ok": True, "spl": "search x", "evidence": [{"a": 1}]}]
        raise copilot_router.LLMError("slow", category="timeout", retryable=True)

    seen = _fallback_env(monkeypatch, agentic)
    got = []

    def hook(calls):
        got.append(calls)
        return "user + evidence"

    _, engine, _ = copilot_router.chat_json("sk", "s", "user", {}, tools=True, trace_out=[], fallback_user=hook)
    assert engine == "requests" and seen["user"] == "user + evidence"
    assert got[0][0]["evidence"] == [{"a": 1}]


def test_requests_fallback_keeps_prompt_without_evidence_or_on_hook_error(monkeypatch):
    def agentic(sk, system, user, cfg, trace_out=None, **k):
        raise copilot_router.LLMError("bad json", category="server", retryable=True)

    seen = _fallback_env(monkeypatch, agentic)
    got = []
    # No calls: the hook still sees the fallback (so the handler's count resets
    # on failover) and its None keeps the original prompt.
    copilot_router.chat_json("sk", "s", "user", {}, tools=True, trace_out=[],
                             fallback_user=lambda c: got.append(c))
    assert seen["user"] == "user" and got == [[]]

    def agentic2(sk, system, user, cfg, trace_out=None, **k):
        trace_out[:] = [{"tool": "run_spl", "ok": True}]
        raise copilot_router.LLMError("bad json", category="server", retryable=True)

    seen = _fallback_env(monkeypatch, agentic2)

    def broken(calls):
        raise ValueError("boom")

    copilot_router.chat_json("sk", "s", "user", {}, tools=True, trace_out=[], fallback_user=broken)
    assert seen["user"] == "user"


def test_context_count_is_what_the_conclusion_was_built_from():
    calls = [
        {"tool": "run_spl", "ok": True, "evidence": [{"a": 1}, {"a": 2}, {"a": 3}]},
        {"tool": "run_spl", "ok": False, "refused": True},
        {"tool": "get_fields", "ok": True, "count": 40},  # schema probe, not context
    ]
    assert inv.count_context(None, "agentic", calls, 0) == 3
    assert inv.count_context('[{"e": 1}, {"e": 2}]', "agentic", calls, 0) == 5
    assert inv.count_context(None, "requests", calls, 2) == 2  # rows that fit the fallback prompt
    assert inv.count_context("plain text blob", "requests", [], 0) == 1
    assert inv.count_context(None, "requests", [], 0) == 0


def test_trace_append_never_recreates_a_cleaned_up_trace(tmp_path):
    from copilot_toolguard import read_trace, trace_append
    p = tmp_path / "t.jsonl"
    p.write_text("")
    trace_append(str(p), "run_spl", True, evidence=[{"x": 1}])
    assert read_trace(str(p))[0]["evidence"] == [{"x": 1}]
    p.unlink()  # copilot_agent removed it when the turn ended
    trace_append(str(p), "run_spl", True, evidence=[{"x": 2}])  # late tool write
    assert not p.exists()


def test_evidence_context_shares_the_context_cap_with_caller_context():
    calls = [{"tool": "run_spl", "ok": True, "spl": f"q{i}", "evidence": [{"v": "x" * 60}]} for i in range(5)]
    full, n_full, _ = inv.evidence_context(calls, "airgapped")
    text, n, _ = inv.evidence_context(calls, "airgapped", limit=200)
    assert n_full == 5 and n == 2 and len(text) <= 200
    assert inv.evidence_context(calls, "airgapped", limit=0) == (None, 0, 0)


def test_fallback_after_agentic_failure_is_flagged_degraded():
    r = {}
    inv.mark_fallback(r, "requests", [(3, 9), (2, 5)])  # last provider's prompt wins
    assert r == {"degraded": True, "fallback_searches": 2}
    r = {}
    inv.mark_fallback(r, "requests", [(0, 0)])  # agent gathered nothing: alert only
    assert r == {"degraded": True, "fallback_searches": 0}
    for engine, fq in (("agentic", []), ("requests", [])):  # agentic answered / no agentic attempt
        r = {}
        inv.mark_fallback(r, engine, fq)
        assert r == {}


def test_other_tool_failures_audit_a_code_not_the_exception(tools_mod, monkeypatch):
    import copilot_kb
    recs = _capture(tools_mod, monkeypatch)
    monkeypatch.setattr(tools_mod, "_mask_text", lambda s: s.replace("alice", "[USER]"))

    def boom(*a, **k):
        raise RuntimeError("no KB row for user=alice")

    monkeypatch.setattr(copilot_kb, "retrieve", boom)
    out = json.loads(tools_mod.search_kb(_Ctx(), "who is alice"))
    (r,) = recs
    assert r["error"] == "kb_unavailable" and "alice" not in r["message"]
    assert "alice" not in out["error"]
    # The audit keeps the code only.
    assert {k: v for k, v in r.items() if k not in copilot_agent._TRACE_TEXT_KEYS}["error"] == "kb_unavailable"
    src = open(tools_mod.__file__, encoding="utf-8").read()
    assert "error=str(" not in src  # no tool traces raw exception text as its code


def test_run_spl_hints_list_indexes_on_empty_index_less_search(tools_mod, monkeypatch):
    # rc11: four index-less searches hit only the default indexes, 0 rows each.
    recs = _capture(tools_mod, monkeypatch)
    rows = []
    monkeypatch.setattr(tools_mod, "_rows", lambda ctx, q, n: list(rows))
    for spl in ("sourcetype=proxy:web host=WS-FIN-07", "search user=jdoe | stats count"):
        out = json.loads(tools_mod.run_spl(_Ctx(), spl))
        assert out["row_count"] == 0 and "list_indexes" in out["hint"], spl
    assert recs[-1]["ok"] is True and "hint" not in recs[-1]
    for spl in ("index=rst_wp host=WS-FIN-07", "index IN (rst_wp, main) host=x", "| tstats count where index=* by index",
                "| metadata type=hosts", "| inputlookup assets.csv", "| makeresults", "| eventcount summarize=false"):
        out = json.loads(tools_mod.run_spl(_Ctx(), spl))
        assert "hint" not in out, spl
    rows.append({"a": 1})
    out = json.loads(tools_mod.run_spl(_Ctx(), "sourcetype=proxy:web"))
    assert out == {"ok": True, "row_count": 1, "rows": [{"a": 1}]}


def test_run_spl_cuts_long_rows_to_what_fits_and_says_so(tools_mod, monkeypatch):
    _capture(tools_mod, monkeypatch)
    monkeypatch.setattr(tools_mod, "_rows", lambda ctx, q, n: [{"_raw": "x" * 700}] * 12)
    out = json.loads(tools_mod.run_spl(_Ctx(), "index=main"))
    assert (out["row_count"], len(out["rows"])) == (12, 8) and "first 8 rows only" in out["note"]
    monkeypatch.setattr(tools_mod, "_rows", lambda ctx, q, n: [{"_raw": "x" * 9000}] * 12)
    assert len(json.loads(tools_mod.run_spl(_Ctx(), "index=main"))["rows"]) == 5  # never fewer than before
    monkeypatch.setattr(tools_mod, "_rows", lambda ctx, q, n: [{"a": 1}] * 3)
    assert "note" not in json.loads(tools_mod.run_spl(_Ctx(), "index=main"))


def test_requests_fallback_is_told_the_tools_are_gone(monkeypatch):
    # Left with a prompt that describes tools, a real model answered with raw tool-call markup.
    def agentic(sk, system, user, cfg, **k):
        raise copilot_router.LLMError("down", category="server", retryable=True)

    _fallback_env(monkeypatch, agentic)
    systems = []
    client = FakeClient()
    client.chat_json = lambda system, user: systems.append(system) or {"ok": True}
    monkeypatch.setattr("copilot_config.make_client", lambda *a, **k: client)
    copilot_router.chat_json("sk", "sys", "u", {}, tools=True)
    copilot_router.chat_json("sk", "sys", "u", {}, tools=False)
    assert systems[0].endswith(copilot_router.NO_TOOLS_NOTE) and copilot_router.NO_TOOLS_NOTE not in systems[1]


def test_a_failed_agent_run_logs_one_line_with_its_root_cause(monkeypatch, caplog):
    # splunkd files every stderr line as an ERROR: a traceback counted as 100+ of them.
    def agentic(sk, system, user, cfg, **k):
        try:
            raise ConnectionError("Error 429\nslow down")
        except ConnectionError as inner:
            raise copilot_router.LLMError("model call failed", category="server", retryable=True) from inner

    _fallback_env(monkeypatch, agentic)
    with caplog.at_level("INFO", logger=copilot_router.logger.name):
        copilot_router.chat_json("sk", "s", "u", {}, tools=False)
    (rec,) = [r for r in caplog.records if "agentic path failed" in r.getMessage()]
    msg = rec.getMessage()
    assert rec.exc_info is None and "\n" not in msg
    assert "model call failed" in msg and "ConnectionError: Error 429 slow down" in msg and "test_investigate_trace.py:" in msg
    grouped = ExceptionGroup("unhandled errors in a TaskGroup", [ValueError("real reason")])
    assert "ValueError: real reason" in copilot_router._one_line(grouped)
