# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Reversible cloud-mode placeholders (copilot_masking.Vault).

Bug (2.0.16): cloud masking was lossy (`10.10.20.x`, `j***n`), so a value the
agent copied from masked data into an SPL condition ran against the placeholder
and found nothing. Now each real value gets a per-run `shape#N` token the tools
restore right before a search executes; the read-only guard re-checks the SPL
that actually runs.
"""
from __future__ import annotations

import importlib
import json
import os
import sys
import types

import pytest

import copilot_masking as m
from copilot_toolguard import is_read_only


@pytest.fixture
def vault():
    v = m.begin_vault("cloud")
    yield v
    m.end_vault()


# ------------------------------------------------------------ token format
def test_round_trip_and_stable_tokens(vault):
    doc = {"src_ip": "10.10.20.5", "user": "jchen", "email": "jchen@corp.com"}
    masked = m.mask_doc(doc, "cloud")
    assert masked == {"src_ip": "10.10.20.x#1", "user": "j***n#1", "email": "***@corp.com#1"}
    # Same value -> same token, across calls and across mask_text / mask_doc.
    assert m.mask_text("login from 10.10.20.5 by jchen@corp.com", "cloud") == \
        "login from 10.10.20.x#1 by ***@corp.com#1"
    assert vault.unmask_text("j***n#1 at 10.10.20.x#1") == "jchen at 10.10.20.5"


def test_collisions_get_distinct_tokens(vault):
    a = m.mask_doc({"src_ip": "10.10.20.5", "user": "jchen"}, "cloud")
    b = m.mask_doc({"src_ip": "10.10.20.9", "user": "joan"}, "cloud")
    assert (a["src_ip"], b["src_ip"]) == ("10.10.20.x#1", "10.10.20.x#2")
    assert (a["user"], b["user"]) == ("j***n#1", "j***n#2")
    assert vault.unmask_text("j***n#2 / 10.10.20.x#2") == "joan / 10.10.20.9"


def test_whole_token_match_only(vault):
    for i in range(1, 13):
        m.mask_text(f"10.0.0.{i}", "cloud")
    assert vault.unmask_text("10.0.0.x#1 10.0.0.x#12") == "10.0.0.1 10.0.0.12"
    # Unknown / invented placeholders drop to their lossy shape (no run number).
    assert vault.unmask_text("10.0.0.x#99 and 10.0.0.x") == "10.0.0.x and 10.0.0.x"


def test_tokens_are_not_remasked(vault):
    once = m.mask_text("a 10.1.2.3 b@x.com", "cloud")
    assert m.mask_text(once, "cloud") == once


def test_field_masking_keeps_this_runs_placeholders(vault):
    """Tokenised rows re-masked by field name (the requests fallback's evidence
    context) must keep their tokens, not get a placeholder of a placeholder."""
    once = m.mask_doc({"user": "jchen", "email": "j@corp.com", "src_ip": "10.1.2.3"}, "cloud")
    assert m.mask_doc(once, "cloud") == once
    assert len(vault) == 3


def test_without_vault_masking_is_unchanged():
    m.end_vault()
    assert m.mask_doc({"src_ip": "10.10.20.5", "user": "jchen"}, "cloud") == \
        {"src_ip": "10.10.20.x", "user": "j***n"}


def test_private_mode_gets_numbered_placeholders_too():
    """Private masks queryable values as well (/16, jc***n, j***n@corp.com), so
    the agent's searches hit the same 0-row problem without a vault."""
    v = m.begin_vault("private")
    try:
        doc = m.mask_doc({"src_ip": "10.10.20.5", "dest_ip": "10.10.30.9", "user": "jchen_admin",
                          "email": "jchen@corp.com"}, "private")
        assert doc == {"src_ip": "10.10.x.x#1", "dest_ip": "10.10.x.x#2", "user": "jc***n#1",
                       "email": "j***n@corp.com#1"}
        assert m.mask_text(json.dumps(doc), "private") == json.dumps(doc)  # stable on re-mask
        assert v.unmask_spl("search index=a src_ip=10.10.x.x#2 user=jc***n#1") ==             'search index=a src_ip="10.10.30.9" user="jchen_admin"'
    finally:
        m.end_vault()


def test_airgapped_gets_no_vault():
    assert m.begin_vault("airgapped") is None
    assert m.mask_doc({"src_ip": "10.10.20.5"}, "private") == {"src_ip": "10.10.x.x"}
    m.end_vault()


def test_existing_mask_tail_is_not_taken_for_an_email():
    assert m.mask_text("by j***n@corp.com", "private") == "by j***n@corp.com"


# ------------------------------------------------------------- SPL restore
def test_unmask_spl_quotes_unquoted_and_escapes_quoted(vault):
    m.mask_doc({"src_ip": "10.10.20.5", "user": "jchen"}, "cloud")
    spl = 'search index=fw src_ip=10.10.20.x#1 OR user="j***n#1" | stats count'
    assert vault.unmask_spl(spl) == 'search index=fw src_ip="10.10.20.5" OR user="jchen" | stats count'


@pytest.mark.parametrize("real,expect_ok", [
    ('ev"il', True),            # quote escaped -> stays one literal
    ("a\\", True),              # trailing backslash can't escape the closing quote
    ("x | delete", False),      # pipe: guard (not quote-aware) refuses -> fail closed
    ("x`m`", False),            # backtick macros are refused anywhere
])
def test_unmask_spl_hostile_values(vault, real, expect_ok):
    tok = m.mask_doc({"user": real}, "cloud")["user"]
    for spl in (f"search index=a user={tok}", f'search index=a user="{tok}"'):
        out = vault.unmask_spl(spl)
        assert is_read_only(out)[0] is expect_ok, out
        if expect_ok:
            # exactly one string literal holds the value, correctly escaped
            lit = '"' + real.replace("\\", "\\\\").replace('"', '\\"') + '"'
            assert out == f"search index=a user={lit}", out


def test_unmask_spl_refuses_command_position(vault):
    tok = m.mask_doc({"user": "delete"}, "cloud")["user"]
    with pytest.raises(ValueError):
        vault.unmask_spl(f"search index=a | {tok}")
    with pytest.raises(ValueError):
        vault.unmask_spl(f"search index=a [ {tok} ]")
    # As a value it is just a quoted literal, and the guard is happy.
    assert is_read_only(vault.unmask_spl(f"search index=a user={tok}"))[0]


def test_unmask_obj_routes_spl_keys(vault):
    m.mask_doc({"src_ip": "10.10.20.5"}, "cloud")
    out = vault.unmask_obj({"spl": "search src_ip=10.10.20.x#1", "explanation": "来自 10.10.20.x#1",
                            "hunts": [{"query": "search src_ip=10.10.20.x#1"}]})
    assert out == {"spl": 'search src_ip="10.10.20.5"', "explanation": "来自 10.10.20.5",
                   "hunts": [{"query": 'search src_ip="10.10.20.5"'}]}


def test_mask_known_catches_free_text(vault):
    m.mask_doc({"user": "jchen"}, "cloud")
    assert vault.mask_known('{"_raw": "Failed password for jchen from x"}') == \
        '{"_raw": "Failed password for j***n#1 from x"}'
    assert vault.mask_known("jchenx") == "jchenx"


def test_mask_known_ignores_case(vault):
    m.mask_doc({"user": "jchen"}, "cloud")
    assert vault.mask_known("JChen logged in; JCHEN again") == "j***n#1 logged in; j***n#1 again"


def test_mask_known_obj_leaves_keys_and_literals_alone(vault):
    """A real value equal to a key or a JSON literal must not corrupt the doc."""
    m.mask_doc({"user": "null", "account": "user"}, "cloud")
    doc = {"user": "null", "x": None, "msg": "by user null", "n": 3}
    assert vault.mask_known_obj(doc) == {"user": "n***l#1", "x": None, "msg": "by u***r#1 n***l#1", "n": 3}


def test_mask_spl_masks_values_by_field_name(vault):
    out = m.mask_spl('search index=auth user="jchen" src_ip=10.10.20.5 action=failure', "cloud")
    assert out == 'search index=auth user="j***n#1" src_ip=10.10.20.x#1 action=failure'


# ------------------------------------------------- parent <-> tool subprocess
def test_share_attach_absorb_round_trip(vault):
    pytest.importorskip("cryptography")
    m.mask_doc({"src_ip": "10.10.20.5"}, "cloud")
    path, key = vault.share()
    try:
        raw = open(path, "rb").read()
        assert b"10.10.20.5" not in raw and b"10.10.20.x" not in raw  # ciphertext only
        child = m.Vault.attach(path, key)
        assert child.unmask_text("10.10.20.x#1") == "10.10.20.5"
        assert child.token("10.10.20.x", "10.10.20.7") == "10.10.20.x#2"   # continues numbering
        assert child.token("j***n", "jchen") == "j***n#1"
        assert b"jchen" not in open(path, "rb").read()
        vault.absorb(path, key)
        assert vault.unmask_text("j***n#1 10.10.20.x#2") == "jchen 10.10.20.7"
        # The parent's next allocation in that /24 doesn't reuse #2.
        assert m.mask_text("10.10.20.8", "cloud") == "10.10.20.x#3"
    finally:
        os.remove(path)


def test_conflicting_entry_leaves_token_masked(vault):
    m.mask_doc({"src_ip": "10.10.20.5"}, "cloud")
    vault.add(["10.10.20.x", 1, "10.10.20.99"])
    assert vault.unmask_text("10.10.20.x#1") == "10.10.20.x"


def test_absorb_skips_garbage_lines(vault, tmp_path):
    pytest.importorskip("cryptography")
    path, key = vault.share()
    with open(path, "ab") as fh:
        fh.write(b"not-a-fernet-token\n")
    vault.absorb(path, key)  # no raise
    os.remove(path)


# ------------------------------------------------------------- tools.run_spl
@pytest.fixture
def tools_cloud(monkeypatch):
    """bin/tools.py with the splunklib.ai registry stubbed and a parent vault
    handed over via env, exactly as copilot_agent does it."""
    pytest.importorskip("cryptography")
    reg = types.ModuleType("splunklib.ai.registry")

    class ToolRegistry:
        def tool(self, *a, **k):
            return lambda fn: fn

    reg.ToolContext, reg.ToolRegistry = object, ToolRegistry
    ai = types.ModuleType("splunklib.ai")
    ai.registry = reg
    pkg = types.ModuleType("splunklib")
    pkg.ai = ai
    for name, mod in (("splunklib", pkg), ("splunklib.ai", ai), ("splunklib.ai.registry", reg),
                      ("splunklib.results", types.ModuleType("splunklib.results"))):
        monkeypatch.setitem(sys.modules, name, mod)

    parent = m.Vault()
    parent.token("10.10.20.x", "10.10.20.5")
    parent.token("j***n", "jchen")
    parent.token("d***e", "delete")
    parent.token("x***e", "x | delete")
    path, key = parent.share()
    for k, v in {"RST_COPILOT_TOOL_MASK": "cloud", "RST_COPILOT_TOOL_VAULT": path,
                 "RST_COPILOT_TOOL_VAULT_KEY": key, "RST_COPILOT_TOOL_MAX": "0",
                 "RST_COPILOT_TOOL_TRACE": "", "RST_COPILOT_TOOL_INDEXES": ""}.items():
        monkeypatch.setenv(k, v)
    sys.modules.pop("tools", None)
    mod = importlib.import_module("tools")
    executed, traced = [], []
    mod._trace = lambda tool, ok, **extra: traced.append((tool, ok, extra))
    yield mod, parent, path, key, executed, traced
    sys.modules.pop("tools", None)
    m.end_vault()
    os.remove(path)


def _ctx():
    return type("C", (), {"service": None})()


def test_run_spl_executes_real_values_and_masks_rows(tools_cloud):
    tools, parent, path, key, executed, _ = tools_cloud

    def rows(ctx, spl, count):
        executed.append(spl)
        return [{"src_ip": "10.10.20.5", "dest_ip": "10.10.20.9", "user": "jchen",
                 "_raw": "Accepted password for jchen"}]
    tools._rows = rows
    out = json.loads(tools.run_spl(_ctx(), 'index=auth src_ip=10.10.20.x#1 user="j***n#1"'))
    assert executed == ['search index=auth src_ip="10.10.20.5" user="jchen"']
    row = out["rows"][0]
    assert row == {"src_ip": "10.10.20.x#1", "dest_ip": "10.10.20.x#2", "user": "j***n#1",
                   "_raw": "Accepted password for j***n#1"}
    # The new token reaches the parent through the encrypted hand-off.
    parent.absorb(path, key)
    assert parent.unmask_text("10.10.20.x#2") == "10.10.20.9"


def test_run_spl_guard_rechecks_after_unmask(tools_cloud):
    tools, _p, _path, _key, executed, traced = tools_cloud
    tools._rows = lambda ctx, spl, count: executed.append(spl) or []
    out = json.loads(tools.run_spl(_ctx(), "search index=a | d***e#1"))
    assert out["error"].startswith("refused") and executed == []
    assert "delete" not in json.dumps(out) and "delete" not in json.dumps(traced)


def test_run_spl_guard_runs_on_the_executed_spl(tools_cloud):
    """The masked SPL passes the guard; the restored one (a value holding a
    pipe) must not run."""
    tools, _p, _path, _key, executed, traced = tools_cloud
    tools._rows = lambda ctx, spl, count: executed.append(spl) or []
    assert is_read_only("search index=a user=x***e#1")[0]
    out = json.loads(tools.run_spl(_ctx(), "search index=a user=x***e#1"))
    assert out["error"].startswith("refused") and executed == []
    assert traced == [("run_spl", False, {"error": "refused_after_unmask", "refused": True,
                                          "spl": "search index=a user=x***e#1"})]


def test_run_spl_time_guards_rerun_after_unmask(tools_cloud, monkeypatch):
    """A restored value must not add a second bound or an unrunnable one."""
    tools, _p, _path, _key, executed, traced = tools_cloud
    tools._rows = lambda ctx, spl, count: executed.append(spl) or []
    for restored in ("search index=a earliest=-1h user=x earliest=-30d", "search index=a earliest=10/01/2026 user=x"):
        monkeypatch.setattr(tools._VAULT, "unmask_spl", lambda q, r=restored: r)
        out = json.loads(tools.run_spl(_ctx(), "search index=a earliest=-1h user=j***n#1"))
        assert out["error"] == "refused: this search is not allowed once masked values are restored", restored
    assert executed == []


def test_run_spl_time_window_rechecked_after_unmask(tools_cloud, monkeypatch):
    """Restored values that put the bound inside an OR branch, or collapse the
    window, are refused generically; no value reaches the trace. The OR case
    needs the branch re-check (7d5c1fe on); the empty window is a pin (c4599cf
    already re-checked it)."""
    tools, _p, _path, _key, executed, traced = tools_cloud
    tools._rows = lambda ctx, spl, count: executed.append(spl) or []
    masked = "search index=a earliest=10/12/2026:00:00:00 latest=10/13/2026:00:00:00 user=j***n#1"
    for restored in ("search (index=a earliest=10/12/2026:00:00:00 user=jchen) OR (index=b) latest=10/13/2026:00:00:00",
                     "search index=a earliest=10/12/2026:00:00:00 latest=10/12/2026:00:00:00 user=jchen"):
        traced.clear()
        monkeypatch.setattr(tools._VAULT, "unmask_spl", lambda q, r=restored: r)
        out = json.loads(tools.run_spl(_ctx(), masked))
        assert out["error"] == "refused: this search is not allowed once masked values are restored", restored
        assert traced == [("run_spl", False, {"error": "refused_after_unmask", "refused": True, "spl": masked})]
        assert "jchen" not in json.dumps(traced) and "jchen" not in json.dumps(out)
    assert executed == []


def test_run_spl_error_text_is_remasked(tools_cloud):
    tools, *_ = tools_cloud

    def boom(ctx, spl, count):
        raise RuntimeError(f"Error in 'search': bad term near {spl}")
    tools._rows = boom
    out = tools.run_spl(_ctx(), 'index=a user="j***n#1" src_ip=10.10.20.x#1')
    assert "jchen" not in out and "10.10.20.5" not in out and "j***n#1" in out


# --------------------------------------------- agent hand-off + env hygiene
def test_agent_pops_vault_env():
    src = open(os.path.join(os.path.dirname(m.__file__), "copilot_agent.py"), encoding="utf-8").read()
    assert '"RST_COPILOT_TOOL_VAULT"' in src and '"RST_COPILOT_TOOL_VAULT_KEY"' in src


def test_router_adds_placeholder_note_only_under_a_vault(monkeypatch):
    import copilot_providers
    import copilot_router
    seen = []
    monkeypatch.setattr(copilot_providers, "resolve_providers", lambda *a, **k: [{"_provider_id": "p"}])
    monkeypatch.setattr(copilot_router, "_try_one",
                        lambda sk, system, user, *a, **k: seen.append((system, user)) or ({}, "requests", None))
    copilot_router._breakers.clear()
    copilot_router.chat_json("sk", "SYS", "u", {})
    m.begin_vault("cloud")
    try:
        prompt = m.mask_text('{"src_ip": "10.10.20.5", "user": "jchen"}', "cloud")
        copilot_router.chat_json("sk", "SYS", prompt, {})
    finally:
        m.end_vault()
    assert seen[0][0] == "SYS"
    assert seen[1][0] == "SYS" + m.PLACEHOLDER_NOTE
    assert "10.10.20.5" not in seen[1][1] and "jchen" not in seen[1][1]


def test_agent_audit_trace_never_holds_the_vault(monkeypatch, tmp_path):
    """The agentic_tools audit event is built from the trace file only; the
    vault hand-off is a separate, encrypted file."""
    import copilot_agent
    import copilot_audit
    from copilot_toolguard import read_trace, trace_append
    trace = tmp_path / "t.jsonl"
    trace.write_text("")  # copilot_agent creates it; trace_append only appends
    trace_append(str(trace), "run_spl", True, row_count=1)
    recorded = []
    monkeypatch.setattr(copilot_audit, "record", lambda *a, **k: recorded.append((a, k)))
    m.begin_vault("cloud")
    try:
        m.mask_doc({"user": "jchen"}, "cloud")
        copilot_agent._emit_tool_trace(read_trace(str(trace)), "cloud")
    finally:
        m.end_vault()
    assert recorded and "jchen" not in json.dumps(recorded) and "j***n" not in json.dumps(recorded)


# ------------------------------------------------------------------ NL→SPL
class _Conf:
    def __init__(self):
        self.data = {}

    def append(self, k, v):
        self.data[k] = v


def _nl2spl(monkeypatch, mode, llm_spl, prior=None):
    import copilot_nl2spl_handler as H
    sent = {}
    monkeypatch.setattr(H, "get_masking_mode", lambda sk: mode)
    monkeypatch.setattr(H, "load_llm_config", lambda sk: {"model": "x"})
    monkeypatch.setattr(H.copilot_bootstrap, "agentic_available", lambda: False)
    monkeypatch.setattr(H.copilot_kb, "retrieve", lambda *a, **k: [])
    monkeypatch.setattr(H.copilot_solutions, "similar", lambda *a, **k: [])
    monkeypatch.setattr(H.copilot_conversations, "prior_turns_with_meta",
                        lambda *a, **k: (prior or [], {"used": len(prior or []), "dropped": 0}))
    monkeypatch.setattr(H.copilot_conversations, "save_turn", lambda *a, **k: None)
    monkeypatch.setattr(H, "audit_record", lambda *a, **k: sent.setdefault("audit", (a, k)))

    def schema(sk, index=None, sourcetype=None, mask_mode=None, user=""):
        return "- user（如 " + ", ".join(m.mask_field_samples("user", ["jchen", "joan"], mask_mode)) + "）"
    monkeypatch.setattr(H, "build_schema_context", schema)

    def chat(sk, system, user_prompt, cfg, **k):
        sent["prompt"] = user_prompt
        return {"spl": llm_spl, "explanation": "查 j***n#2 的失败登录", "confidence": "high"}, "requests", None
    monkeypatch.setattr(H.copilot_router, "chat_json", chat)
    h = H.CopilotNL2SPLHandler.__new__(H.CopilotNL2SPLHandler)
    h.getSessionKey = lambda: "sk"
    h.userName = "alice"
    h._enforce_rate_limit = lambda: None
    args = {"natural_language": "joan 最近的失败登录", "index_hint": "auth", "sourcetype_hint": "linux_secure"}
    if prior:
        args["thread_id"] = "t1"
    h.callerArgs = type("A", (), {"data": {k: [v] for k, v in args.items()}})()
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    return conf["result"].data, sent


def test_nl2spl_cloud_returns_runnable_spl_with_real_values(monkeypatch):
    out, sent = _nl2spl(monkeypatch, "cloud", 'search index=auth user=j***n#2 action=failure')
    assert out["spl"] == 'search index=auth user="joan" action=failure'
    assert out["explanation"] == "查 joan 的失败登录"
    assert "j***n#1" in sent["prompt"] and "jchen" not in sent["prompt"]
    assert "jchen" not in json.dumps(sent["audit"]) and "joan" not in json.dumps(sent["audit"][1])
    assert m.active_vault() is None  # ended in finally


def test_nl2spl_cloud_masks_saved_spl_of_earlier_turns(monkeypatch):
    prior = [{"question": "q", "spl": 'search index=auth user="jchen" src_ip=10.10.20.5'}]
    _out, sent = _nl2spl(monkeypatch, "cloud", "search index=auth", prior=prior)
    assert "jchen" not in sent["prompt"] and "10.10.20.5" not in sent["prompt"]


def test_nl2spl_private_mode_restores_placeholders(monkeypatch):
    out, sent = _nl2spl(monkeypatch, "private", "search index=auth user=jc***n#1")
    assert out["spl"] == 'search index=auth user="jchen"'
    assert "jc***n#1" in sent["prompt"] and "jchen" not in sent["prompt"]


def test_run_spl_rows_are_tokenised_in_place(tools_cloud):
    """The rows themselves (not just the returned JSON) carry the tokens, so
    anything built from them later (e.g. a fallback prompt) matches."""
    tools, *_ = tools_cloud
    tools._rows = lambda ctx, spl, count: [{"_raw": "Accepted password for jchen"}]
    out = json.loads(tools.run_spl(_ctx(), "search index=a"))
    assert out["rows"] == [{"_raw": "Accepted password for j***n#1"}]


# ------------------------------------------------------- incident report
def test_incident_exec_summary_remasks_the_restored_investigation(monkeypatch):
    """The investigation the report page posts back carries real values (the
    analyst's copy); the exec-summary prompt must not."""
    import copilot_config
    import copilot_router
    ir = pytest.importorskip("ee.incident_report")
    sent = {}

    def chat(sk, system, user, cfg, **k):
        sent["prompt"] = user
        return {"exec_summary": "j***n#1 从 10.10.20.x#1 登录"}, "requests", None
    monkeypatch.setattr(copilot_router, "chat_json", chat)
    monkeypatch.setattr(copilot_config, "get_masking_mode", lambda sk: "cloud")
    inv = {"alert_type": "brute force", "summary": "jchen logged in from 10.10.20.5 after 40 failures",
           "affected_assets": [{"type": "user", "id": "jchen"}, {"type": "ip", "id": "10.10.20.5"}],
           "recommended_actions": ["disable account jchen"]}
    text, _usage = ir.exec_summary("sk", {"user": "jchen", "src_ip": "10.10.20.5"}, inv, {})
    assert "jchen" not in sent["prompt"] and "10.10.20.5" not in sent["prompt"]
    assert "j***n#1" in sent["prompt"] and "10.10.20.x#1" in sent["prompt"]
    assert text == "jchen 从 10.10.20.5 登录"  # the report itself shows real values
    assert m.active_vault() is None


def test_nl2spl_correction_proposal_stays_masked(monkeypatch):
    """A confirmed correction becomes a KB fact injected into later prompts:
    no real value, and no run-scoped number that would mean someone else next run."""
    import copilot_nl2spl_handler as H
    monkeypatch.setattr(H.copilot_corrections, "looks_like_correction", lambda q: True)
    monkeypatch.setattr(H.copilot_corrections, "distill",
                        lambda *a, **k: {"title": "j***n#2 用 user 字段", "content": "查 j***n#2 时用 user"})
    out, _sent = _nl2spl(monkeypatch, "cloud", "search index=auth",
                         prior=[{"question": "q", "spl": "search index=auth"}])
    proposal = json.loads(out["correction_proposal"])
    assert proposal == {"title": "j***n 用 user 字段", "content": "查 j***n 时用 user"}
    # after a troubleshooting turn there is no SPL to correct
    out, _sent = _nl2spl(monkeypatch, "cloud", "search index=auth", prior=[{"question": "why", "spl": ""}])
    assert "correction_proposal" not in out and "correction_of" not in out


def test_mask_spl_covers_in_lists_eval_equality_and_known_values(vault):
    spl = ('search index=auth user IN ("jchen", joan) | where account=="bob" '
           '| eval hit=if(match(_raw, "jchen"), 1, 0)')
    out = m.mask_spl(spl, "cloud")
    for real in ("jchen", "joan", "bob"):
        assert real not in out, out
    assert 'user IN ("j***n#1", j***n#2)' in out and 'account=="b***b#1"' in out
    assert 'match(_raw, "j***n#1")' in out


def test_mask_spl_masks_saved_values_in_private_mode_too():
    assert m.mask_spl('search index=auth user="jchen_admin"', "private") == \
        'search index=auth user="jc***n"'


def test_nl2spl_private_mode_masks_saved_spl_of_earlier_turns(monkeypatch):
    prior = [{"question": "q", "spl": 'search index=auth user="jchen_admin"'}]
    _out, sent = _nl2spl(monkeypatch, "private", "search index=auth", prior=prior)
    assert "jchen_admin" not in sent["prompt"]


def test_search_kb_keeps_the_query_tokenised_and_masks_known_values(tools_cloud, monkeypatch):
    """The query is embedded by an outbound provider and must not carry the real
    value; a hit naming a known user must not reveal who the token is."""
    tools, *_ = tools_cloud
    seen = []
    kb = types.ModuleType("copilot_kb")
    kb.retrieve = lambda sk, q, k=3, user=None: seen.append(q) or [
        {"title": "JChen runbook", "text": "jchen owns the VPN", "score": 1}]
    monkeypatch.setitem(sys.modules, "copilot_kb", kb)
    out = tools.search_kb(_ctx(), "j***n#1 VPN")
    assert seen == ["j***n#1 VPN"]
    assert "jchen" not in out.lower() and "j***n#1 owns the VPN" in out


def test_tool_process_drops_the_vault_key_from_its_env(tools_cloud):
    tools, *_ = tools_cloud
    assert tools._VAULT is not None
    assert "RST_COPILOT_TOOL_VAULT_KEY" not in os.environ and "RST_COPILOT_TOOL_VAULT" not in os.environ


def test_run_spl_masks_renamed_columns_by_their_source_field(tools_cloud):
    tools, *_ = tools_cloud
    tools._rows = lambda ctx, spl, count: [{"who": "mwong", "n": "3"}]
    out = json.loads(tools.run_spl(_ctx(), "search index=a | stats count AS n by user | rename user AS who"))
    assert out["rows"] == [{"who": "m***g#1", "n": "3"}]


def test_get_fields_masks_samples_by_field_name(tools_cloud):
    tools, *_ = tools_cloud
    tools._rows = lambda ctx, spl, count: [
        {"field": "user", "count": "9", "values": json.dumps([{"value": "mwong"}])}]
    out = json.loads(tools.get_fields(_ctx(), "auth", "linux_secure"))
    assert out[0]["samples"] == ["m***g#1"]


def test_child_never_recreates_a_removed_handoff_file(vault):
    pytest.importorskip("cryptography")
    path, key = vault.share()
    child = m.Vault.attach(path, key)
    os.remove(path)  # parent absorbed + removed it; a straggling tool call follows
    with pytest.raises(OSError):
        child.token("10.0.0.x", "10.0.0.7")
    assert not os.path.exists(path)


# ------------------------------------------- explaining a generated query
def test_explain_spl_masks_restored_literals_and_restores_the_rewrite(monkeypatch):
    """ChatPage's 'explain this SPL' posts the turn's SPL, which now holds real
    values restored from placeholders."""
    import copilot_config
    import copilot_router
    import copilot_splexplain
    sent = {}

    def chat(sk, system, user, cfg, **k):
        sent["prompt"] = user
        return {"summary": "s", "optimized_spl": 'search index=auth user="j***n#1" | head 5'}, "requests", None
    monkeypatch.setattr(copilot_router, "chat_json", chat)
    monkeypatch.setattr(copilot_config, "get_masking_mode", lambda sk: "cloud")
    monkeypatch.setattr(copilot_config, "load_llm_config", lambda sk: {})
    r, _, _ = copilot_splexplain.explain_spl("sk", 'search index=auth user="jchen"', "u", with_schema=False)
    assert "jchen" not in sent["prompt"] and "j***n#1" in sent["prompt"]
    assert r["optimized_spl"] == 'search index=auth user="jchen" | head 5'
    assert m.active_vault() is None


def test_explain_result_masks_the_turns_spl(monkeypatch):
    import copilot_explain_handler as H
    sent = {}
    monkeypatch.setattr(H, "get_masking_mode", lambda sk: "cloud")
    monkeypatch.setattr(H, "load_llm_config", lambda sk: {"model": "x"})
    monkeypatch.setattr(H, "audit_record", lambda *a, **k: None)
    monkeypatch.setattr(H.copilot_analysis, "record", lambda *a, **k: None)

    def chat(sk, system, user_prompt, cfg, **k):
        sent["prompt"] = user_prompt
        return {"summary": "j***n#1 失败 3 次"}, "requests", None
    monkeypatch.setattr(H.copilot_router, "chat_json", chat)
    h = H.CopilotExplainHandler.__new__(H.CopilotExplainHandler)
    h.getSessionKey = lambda: "sk"
    h.userName = "alice"
    h._enforce_rate_limit = lambda: None
    args = {"op": "explain_result", "question": "失败登录", "spl": 'search index=auth user="jchen"',
            "sample_rows": json.dumps([{"user": "jchen", "count": "3"}])}
    h.callerArgs = type("A", (), {"data": {k: [v] for k, v in args.items()}})()
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    assert "jchen" not in sent["prompt"]
    assert json.loads(conf["result"].data["analysis"])["summary"] == "jchen 失败 3 次"



def test_explain_checks_the_unmasked_advice_spl_before_archiving(monkeypatch):
    """rc14: explain's investigation steps get the same advice-SPL marks as an
    investigation's recommended_actions, on the text the analyst sees."""
    import copilot_explain_handler as H
    order = []
    monkeypatch.setattr(H, "get_masking_mode", lambda sk: "cloud")
    monkeypatch.setattr(H, "load_llm_config", lambda sk: {"model": "x"})
    monkeypatch.setattr(H, "audit_record", lambda *a, **k: None)
    monkeypatch.setattr(H.copilot_analysis, "record", lambda kv, kind, result, **k: order.append(("record", result)))
    monkeypatch.setattr(H.copilot_router, "chat_json", lambda *a, **k: (
        {"investigation": ["`index=dns user=j***n#1 | stats count`"]}, "requests", None))

    def mark(result, sk, user=None, field="recommended_actions"):
        order.append(("check", field, result["investigation"][0]))
        result["spl_check"] = {"0": [{"spl": "x", "kind": "index_missing", "index": "dns"}]}
    monkeypatch.setattr(H.copilot_splcheck, "mark_actions", mark)
    h = H.CopilotExplainHandler.__new__(H.CopilotExplainHandler)
    h.getSessionKey = lambda: "sk"
    h.userName = "alice"
    h._enforce_rate_limit = lambda: None
    args = {"op": "explain_result", "question": "q", "spl": 'search index=auth user="jchen"',
            "sample_rows": json.dumps([{"user": "jchen"}])}
    h.callerArgs = type("A", (), {"data": {k: [v] for k, v in args.items()}})()
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    assert order[0] == ("check", "investigation", "`index=dns user=jchen | stats count`")
    assert order[1][0] == "record" and order[1][1]["spl_check"]["0"][0]["kind"] == "index_missing"
    assert json.loads(conf["result"].data["analysis"])["spl_check"]

def test_tool_process_joins_the_vault_in_private_mode(tools_cloud, monkeypatch):
    _tools, parent, path, key, *_ = tools_cloud
    monkeypatch.setenv("RST_COPILOT_TOOL_MASK", "private")
    monkeypatch.setenv("RST_COPILOT_TOOL_VAULT", path)
    monkeypatch.setenv("RST_COPILOT_TOOL_VAULT_KEY", key)
    sys.modules.pop("tools", None)
    tools = importlib.import_module("tools")
    executed = []
    tools._trace = lambda *a, **k: None
    tools._rows = lambda ctx, spl, count: executed.append(spl) or [{"src_ip": "10.10.20.5"}]
    out = json.loads(tools.run_spl(_ctx(), "search index=a user=j***n#1"))
    assert executed == ['search index=a user="jchen"']
    assert out["rows"] == [{"src_ip": "10.10.x.x#1"}]


# ----------------------------------------------- stale / unknown placeholders
@pytest.mark.parametrize("tok, shape", [
    ("10.10.20.x#3", "10.10.20.x"), ("10.10.x.x#1", "10.10.x.x"), ("2001:db8:1:2::x#4", "2001:db8:1:2::x"),
    ("j***n#2", "j***n"), ("jc***n#1", "jc***n"), ("j*#1", "j*"), ("***@corp.com#1", "***@corp.com"),
    ("j***n@corp.com#1", "j***n@corp.com"), ("j*@corp.com#2", "j*@corp.com")])
def test_strip_tokens_knows_every_shape(tok, shape):
    assert m.strip_tokens(rf'user="{tok}" CORP\{tok}, ({tok})') == rf'user="{shape}" CORP\{shape}, ({shape})'
    assert m.strip_tokens("C# 4 and a*b and #1 x") == "C# 4 and a*b and #1 x"


def test_a_stale_token_never_restores_to_this_runs_value(vault):
    """`j***n#1` saved by an earlier run must not become this run's j***n#1."""
    m.mask_doc({"user": "joan"}, "cloud")             # this run: j***n#1 = joan
    assert vault.unmask_spl('search user="j***n#1"') == 'search user="joan"'
    assert m.mask_spl('search index=a | where like(_raw, "%j***n#1%")', "cloud") ==         'search index=a | where like(_raw, "%j***n%")'
    # #7 names a value of another run (history, a KB fact): never this run's #1,
    # even though the shape fits exactly one value here.
    assert vault.unmask_text("seen j***n#7") == "seen j***n"
    assert vault.unmask_spl('search user="J***N#7"') == 'search user="J***N"'
    assert vault.unresolved('search user="J***N"') == ["J***N"]   # run_spl refuses it


def test_unrestorable_spl_is_saved_without_numbers(vault):
    m.mask_doc({"user": "jchen"}, "cloud")
    out = vault.unmask_obj({"spl": "search index=a | j***n#1", "summary": "j***n#1"})
    assert out == {"spl": "search index=a | j***n", "summary": "jchen"}


# ------------------------------------------------------------------- IPv6
def test_ipv6_is_masked_like_ipv4_in_text_and_fields():
    m.end_vault()
    assert m.mask_text("from 2001:db8:1:2:3:4:5:6 to fe80::1%eth0.", "cloud") == \
        "from 2001:db8:1:2::x to fe80:0:0:0::x."
    assert m.mask_text("::ffff:10.1.2.3 up", "cloud") == "::ffff:10.1.2.x up"
    assert m.mask_doc({"src_ip": "2001:db8:abcd:12::5"}, "cloud") == {"src_ip": "2001:db8:abcd:12::x"}
    assert m.mask_doc({"src_ip": "2001:db8:abcd:12::5"}, "private") == {"src_ip": "2001:db8:abcd::x"}
    assert m.mask_doc({"src_ip": "2001:db8::5"}, "airgapped") == {"src_ip": "2001:db8::5"}


@pytest.mark.parametrize("text", [
    "mac 00:1a:2b:3c:4d:5e", "at 12:34:56", "2026-10-12T12:34:56Z", "spl a::b and :: and ::1",
    r'| rex "(?<a>\w+)::(?<b>\d+)"', "dead::beef", "ratio 1:2:3"])
def test_ipv6_false_positives_are_left_alone(text):
    m.end_vault()
    assert m.mask_text(text, "cloud") == text


def test_ipv6_gets_restorable_placeholders(vault):
    out = m.mask_text("2001:db8:1:2::5 then 2001:db8:1:2::6", "cloud")
    assert out == "2001:db8:1:2::x#1 then 2001:db8:1:2::x#2"
    assert m.mask_text(out, "cloud") == out
    assert vault.unmask_spl("search src_ip=2001:db8:1:2::x#2") == 'search src_ip="2001:db8:1:2::6"'
    assert vault.mask_known("seen 2001:DB8:1:2::5") == "seen 2001:db8:1:2::x#1"


# ------------------------------------- incident: names only the free text has
def test_vault_hints_list_restored_values_present_in_the_result(vault):
    m.mask_doc({"user": "jchen", "src_ip": "10.10.20.5", "account": "mwong"}, "cloud")
    result = vault.unmask_obj({"summary": "j***n#1 then m***g#1 escalated", "steps": ["MWONG"]})
    assert sorted(vault.hints(result)) == [["j***n", "jchen"], ["m***g", "mwong"]]


def test_incident_exec_summary_masks_names_only_the_free_text_carries(monkeypatch):
    """mwong is in neither the alert nor the asset list; the hints the
    investigate response carried let the exec summary mask it."""
    import copilot_config
    import copilot_router
    ir = pytest.importorskip("ee.incident_report")
    sent = {}

    def chat(sk, system, user, cfg, **k):
        sent["prompt"] = user
        return {"exec_summary": "mw***s#1 跟进"}, "requests", None
    monkeypatch.setattr(copilot_router, "chat_json", chat)
    monkeypatch.setattr(copilot_config, "get_masking_mode", lambda sk: "private")
    inv = {"summary": "lateral movement by mwong_ops to 2001:db8:1:2::9",
           "affected_assets": [], "recommended_actions": ["call MWONG_OPS"],
           "mask_hints": [["mw***s", "mwong_ops"], ["2001:db8:1::x", "2001:db8:1:2::9"], "junk", [1, 2]]}
    text, _ = ir.exec_summary("sk", {}, inv, {})
    assert "mwong" not in sent["prompt"].lower() and "2001:db8:1:2::9" not in sent["prompt"]
    assert text == "mwong_ops 跟进"
    assert m.active_vault() is None


def test_an_empty_vault_is_still_active(vault):
    """`if vault:` means "masking is reversible here"; a vault with no value yet
    (an alert with nothing to mask) must not read as no vault."""
    assert len(vault) == 0 and bool(vault)


def test_merged_trace_keeps_tokenised_spl_and_evidence(tools_cloud):
    """investigate-trace: the UI trace / fallback evidence carry the model's
    tokenised SPL and the tokenised rows, never the executed values."""
    tools, _p, _path, _key, executed, traced = tools_cloud
    tools._rows = lambda ctx, spl, count: executed.append(spl) or [{"user": "jchen", "_raw": "JCHEN ok"}]
    tools.run_spl(_ctx(), 'index=a user="j***n#1"')
    assert executed == ['search index=a user="jchen"']
    (_tool, ok, extra), = traced
    assert ok and extra["spl"] == 'search index=a user="j***n#1"'
    assert extra["evidence"] == [{"user": "j***n#1", "_raw": "j***n#1 ok"}]


def test_merged_failed_tool_message_masks_known_values(tools_cloud):
    tools, _p, _path, _key, _executed, traced = tools_cloud
    assert tools._failed("search_kb", "kb_unavailable", RuntimeError("no doc for jchen")) == "no doc for j***n#1"


def test_merged_ui_trace_restores_values_for_display_only(vault):
    """ui_trace (the analyst's dialog/record) shows the executed values; the raw
    trace it reads from stays tokenised."""
    import copilot_agent
    m.mask_doc({"user": "jchen"}, "cloud")
    calls = [{"tool": "run_spl", "ok": True, "spl": 'search index=a user="j***n#1"', "row_count": 1},
             {"tool": "run_spl", "ok": False, "error": "search_failed", "message": "bad j***n#1",
              "spl": "search index=a | x"}]
    ui = copilot_agent.ui_trace(calls)
    assert ui[0]["args"] == 'search index=a user="jchen"' and ui[1]["error"] == "search_failed: bad jchen"
    assert calls[0]["spl"] == 'search index=a user="j***n#1"'


def test_non_search_tools_keep_what_the_model_saw_as_trace_evidence(tools_cloud, monkeypatch):
    """get_fields / search_kb / lookup_asset outputs back the evidence check:
    traced as `evidence`, tokenised like the reply, capped."""
    tools, _p, _path, _key, _executed, traced = tools_cloud
    tools._rows = lambda ctx, spl, count: [
        {"field": "user", "count": "9", "values": json.dumps([{"value": "jchen"}])},
        {"field": "host", "count": "9", "values": json.dumps([{"value": "WS-FIN-07"}])}]
    out = tools.get_fields(_ctx(), "auth", "linux_secure")
    kb = types.ModuleType("copilot_kb")
    kb.retrieve = lambda sk, q, k=3, user=None: [{"title": "VPN", "text": "x" * 20000, "score": 1}]
    monkeypatch.setitem(sys.modules, "copilot_kb", kb)
    tools.search_kb(_ctx(), "vpn")
    (t1, ok1, e1), (t2, ok2, e2) = traced
    assert (t1, ok1) == ("get_fields", True) and e1["evidence"] == out
    assert "j***n#1" in e1["evidence"] and "jchen" not in e1["evidence"] and "WS-FIN-07" in e1["evidence"]
    assert (t2, ok2) == ("search_kb", True) and len(e2["evidence"]) == tools.EVIDENCE_TEXT_MAX


# ------------------------------------ rc1 (ent, private): a user in _raw leaked
_ROW = {"_raw": r"Account_Name=j.chen user=j.chen New Process Name: C:\Users\j.chen\AppData\x.exe",
        "Account_Name": "j.chen", "user": "j.chen"}


@pytest.mark.parametrize("mode", ["private", "cloud"])
def test_a_user_tokenised_in_one_field_is_masked_everywhere_in_the_payload(mode):
    """Key order must not matter: `_raw` comes before `user` here."""
    m.begin_vault(mode)
    try:
        for out in (m.mask_spl_rows("search index=a", [dict(_ROW)], mode),
                    m.mask_doc(dict(_ROW), mode),
                    m.mask_text(json.dumps(_ROW), mode)):
            assert "j.chen" not in json.dumps(out), out
    finally:
        m.end_vault()


def test_known_values_also_reach_samples_and_plain_text(vault):
    m.mask_doc({"user": "j.chen"}, "cloud")
    assert m.mask_field_samples("message", [r"login by j.chen"], "cloud") == ["login by j***n#1"]
    assert m.mask_samples(["j.chen ok"], "cloud") == ["j***n#1 ok"]
    assert m.mask_text("j.chen logged on", "cloud") == "j***n#1 logged on"


@pytest.mark.parametrize("field", ["user", "src_user", "dest_user", "user_name", "UserName", "User", "Account_Name",
                                   "TargetUserName", "SubjectUserName", "SamAccountName", "acct", "TargetUser",
                                   "event.user.name", "login", "owner"])
def test_common_username_fields_are_masked_as_users(field):
    m.end_vault()
    assert m.mask_doc({field: "jchen_admin"}, "private") == {field: "jc***n"}
    assert m.mask_doc({field: "jchen"}, "cloud") == {field: "j***n"}


@pytest.mark.parametrize("field", ["useragent", "hostname", "user_count", "account_type", "process"])
def test_lookalike_fields_are_not_users(field):
    m.end_vault()
    assert m.mask_doc({field: "jchen_admin"}, "private") == {field: "jchen_admin"}


# ------------------------------- rc1 (ent): the model wrote j***n for j.***n#1
def test_a_mangled_numbered_placeholder_is_restored_a_numberless_one_never():
    """A number pins the value (`J.***N#1` restores). Without it nothing is
    guessed, even when only one value fits: rc5 showed `j***n` written on
    m.zhang's alert, which a unique-fit rule would have shown as j.chen."""
    v = m.begin_vault("private")
    try:
        m.mask_doc({"user": "j.chen"}, "private")                    # -> j.***n#1
        assert v.unmask_spl("search index=a user=J.***N#1") == 'search index=a user="j.chen"'
        assert v.unmask_spl("search index=a user=J.***N#3") == "search index=a user=J.***N"  # not this run's #
        assert v.unmask_spl('search index=a user="j***n"') == 'search index=a user="j***n"'
        assert v.unresolved('search index=a user="j***n"') == ['j***n']   # run_spl refuses it
        result = v.unmask_obj({"summary": "j***n 运行了 powershell", "affected_assets": [{"id": "j.***n#1"}]})
        assert result == {"summary": "j***n 运行了 powershell", "affected_assets": [{"id": "j.chen"}]}
        assert v.hints(result) == [["j.***n", "j.chen"]]
        assert v.unresolved('search user="j.chen"') == []
    finally:
        m.end_vault()


def test_an_ambiguous_placeholder_is_never_guessed():
    v = m.begin_vault("private")
    try:
        m.mask_doc({"a": {"user": "j.chen"}, "b": {"user": "j_chan"}}, "private")   # j.***n#1, j_***n#1
        assert v.unmask_text("j***n") == "j***n"
        assert v.unmask_text("j.***n#1 / j_***n#1") == "j.chen / j_chan"
        assert v.unresolved('search user="j***n"') == ["j***n"]
        assert v.unresolved('search user=adm* src=10.1.*') == []   # the model's own wildcards
    finally:
        m.end_vault()


def test_run_spl_refuses_a_placeholder_it_cannot_restore(tools_cloud):
    """`j***n` would run as a wildcard on real data and match by luck."""
    tools, parent, path, key, executed, traced = tools_cloud
    tools._VAULT.token("j***n", "jdoe")          # a 2nd j***n value: j***n is now ambiguous
    tools._rows = lambda ctx, spl, count: executed.append(spl) or []
    out = json.loads(tools.run_spl(_ctx(), 'index=a user="j***n"'))
    assert out["error"].startswith("refused") and "#number" in out["error"] and executed == []
    assert traced[-1][2]["error"] == "unrestored_placeholder"
    out = json.loads(tools.run_spl(_ctx(), 'index=a user="j***n#2"'))
    assert executed == ['search index=a user="jdoe"']


def test_run_spl_refuses_an_invented_mask_shape(tools_cloud):
    """rc12: `user="x.***n"` (vault: j.***n#1) ran as a wildcard on real data.
    The refusal's example is a #0 no run mints, never a real-looking token."""
    tools, parent, path, key, executed, traced = tools_cloud
    tools._VAULT.token("j.***n", "j.chen")
    tools._rows = lambda ctx, spl, count: executed.append(spl) or []
    spl = 'search index=rst_wp | where dest="WS-FIN-07" OR user="x.***n" | head 50'
    out = json.loads(tools.run_spl(_ctx(), spl))
    assert out["error"].startswith("refused") and "#number" in out["error"] and executed == []
    assert 'x.***x#0' in out["error"] and "j.***n" not in out["error"]
    assert out["error"].endswith("if the value is not a placeholder, rewrite the search without the "
                                    "#number and without masked-style stars (e.g. user=a*b)")
    assert traced[-1][2]["error"] == "unrestored_placeholder"
    json.loads(tools.run_spl(_ctx(), 'index=a user="j.***n#1"'))
    assert executed == ['search index=a user="j.chen"']


def test_run_spl_refuses_ip_shorthand(tools_cloud):
    """`10.10.20.x#1/x#2` would run as `"10.10.20.57/x#2"`: the second address
    silently never searched. Refused like any unrestored placeholder."""
    tools, parent, path, key, executed, traced = tools_cloud
    a = tools._VAULT.token("10.10.20.x", "10.10.20.57")
    tools._VAULT.token("10.10.20.x", "10.10.20.99")
    tools._rows = lambda ctx, spl, count: executed.append(spl) or []
    out = json.loads(tools.run_spl(_ctx(), f'index=a src="{a}/x#2"'))
    assert out["error"].startswith("refused") and "#number" in out["error"] and executed == []
    assert traced[-1][2]["error"] == "unrestored_placeholder"


def test_placeholder_note_asks_for_verbatim_copies():
    assert "#编号" in m.PLACEHOLDER_NOTE and "x.***x#0" in m.PLACEHOLDER_NOTE and "不要缩写" in m.PLACEHOLDER_NOTE
    # rc5: the old example `j***n` was copied into a recommendation as if it were a user
    assert "j***n" not in m.PLACEHOLDER_NOTE and "j.***n" not in m.PLACEHOLDER_NOTE


def test_ip_shapes_are_not_loosened_into_other_subnets():
    """Dropping dots made 10.10.20.x, 101.0.20.x and 10.102.0.x one key."""
    v = m.begin_vault("cloud")
    try:
        m.mask_doc({"src_ip": "101.0.20.7"}, "cloud")               # -> 101.0.20.x#1
        assert v.unmask_spl('search src_ip="10.10.20.x"') == 'search src_ip="10.10.20.x"'
        assert v.unmask_text("10.102.0.x") == "10.102.0.x"
        # never restored as 101.0.20.x#1's value; refused (rc13) as an IP shape
        # with no number while this run holds IPs: it would match nothing
        assert v.unresolved('search src_ip="10.10.20.x"') == ["10.10.20.x"]
        assert v.unmask_spl('search src_ip="101.0.20.x"') == 'search src_ip="101.0.20.x"'   # no number: not guessed
        m.mask_doc({"email": "jc@corp.com"}, "cloud")               # ***@corp.com#1
        assert v.unmask_text("***@corpcom") == "***@corpcom"         # domain dots count
    finally:
        m.end_vault()


def test_one_star_wildcards_stay_the_models_wildcards():
    """A 2-char user masks as a*#1 (private email: j*@corp.com#1). A bare `a*`
    is never rewritten to that one user (it may be the model's own wildcard),
    but while this run holds an `a*#N` it is refused as unresolved: a dropped
    number would otherwise run `user=a*` over every real a-name. With no such
    placeholder, `user=b*` is just the model's wildcard."""
    v = m.begin_vault("cloud")
    try:
        m.mask_doc({"user": "ab"}, "cloud")                         # -> a*#1
        assert v.unmask_spl("search index=a user=a* | head 5") == "search index=a user=a* | head 5"
        assert v.unresolved("search index=a user=a*") == ["a*"]
        assert v.unresolved("search index=a user=b*") == []
        assert v.unmask_text("users a* and a*#1") == "users a* and ab"
    finally:
        m.end_vault()
    v = m.begin_vault("private")
    try:
        m.mask_doc({"email": "jc@corp.com"}, "private")             # -> j*@corp.com#1
        assert v.unresolved('search email="j*@corp.com"') == ["j*@corp.com"]   # this run minted j*@corp.com#1
        assert v.unmask_spl('search email="j*@corp.com"') == 'search email="j*@corp.com"'
    finally:
        m.end_vault()


@pytest.mark.parametrize("spl,row_field", [("search index=a | timechart span=1h count by user", "_time"),
                                           ("search index=a | chart count over host by user", "host"),
                                           ("search index=a | stats count by host user | xyseries host user count", "host")])
def test_columns_named_after_values_are_masked(spl, row_field):
    """timechart / chart / xyseries make users the column NAMES; the second
    pass left keys alone, so j.chen reached the model as a key."""
    row = {row_field: "WS-FIN-07", "j.chen": "3", "jdoe": "1", "OTHER": "0"}
    v = m.begin_vault("cloud")
    try:
        out = m.mask_spl_rows(spl, [row], "cloud")[0]
        assert "j.chen" not in json.dumps(out) and "jdoe" not in json.dumps(out), out
        assert {row_field, "OTHER"} <= set(out) and out[row_field] == "WS-FIN-07"
        assert set(json.loads(v.unmask_text(json.dumps(out)))) == set(row)   # restorable
    finally:
        m.end_vault()


def test_a_known_value_used_as_a_key_is_masked(vault):
    m.mask_doc({"user": "j.chen"}, "cloud")
    assert m.mask_doc({"logons": {"j.chen": 4}}, "cloud") == {"logons": {"j***n#1": 4}}


def test_past_the_depth_cap_a_subtree_is_redacted_not_sent_raw():
    m.end_vault()
    d = {"user": "j.chen"}
    for _ in range(60):
        d = {"a": d}
    lst = ["10.1.2.3"]
    for _ in range(60):
        lst = [lst]
    for out in (m.mask_doc(d, "cloud"), m.mask_doc({"x": lst}, "cloud")):
        text = json.dumps(out)
        assert "j.chen" not in text and "10.1.2.3" not in text and "[REDACTED]" in text
    assert m.mask_doc({"a": {"user": "jchen"}}, "cloud") == {"a": {"user": "j***n"}}   # shallow unchanged


def test_nested_lists_get_one_known_value_pass(vault, monkeypatch):
    m.mask_doc({"user": "j.chen"}, "cloud")
    calls = []
    real = m._known
    monkeypatch.setattr(m, "_known", lambda o: calls.append(1) or real(o))
    assert m.mask_doc([[[{"msg": "j.chen here"}]]], "cloud") == [[[{"msg": "j***n#1 here"}]]]
    assert len(calls) == 1


def test_run_spl_refuses_an_unminted_numbered_placeholder(tools_cloud):
    """`k*#3` (never minted) drops to `k*` in unmask_spl, which no shape rule
    refuses (an ordinary wildcard): only its #N shows it was a placeholder."""
    tools, parent, path, key, executed, traced = tools_cloud
    ip = tools._VAULT.token("10.10.20.x", "10.10.20.57")
    tools._rows = lambda ctx, spl, count: executed.append(spl) or []
    out = json.loads(tools.run_spl(_ctx(), 'index=a user="k*#3"'))
    assert out["error"].startswith("refused") and executed == []
    assert traced[-1][2]["error"] == "unrestored_placeholder"
    json.loads(tools.run_spl(_ctx(), f"index=a src={ip}"))
    assert executed == ['search index=a src="10.10.20.57"']


def test_index_guard_refusals_are_traced_as_refused(tools_cloud, monkeypatch):
    """#17: every guard refusal counts in the audit's refused_calls (copilot_agent
    counts refused=True + budget), the schema tools' index guard too."""
    tools, _p, _path, _key, _executed, traced = tools_cloud
    monkeypatch.setattr(tools, "_INDEX_WHITELIST", {"auth"})
    for out in (tools.list_sourcetypes(_ctx(), "secret_idx"), tools.get_fields(_ctx(), "secret_idx", "st")):
        assert json.loads(out)["error"].startswith("refused")
    assert [(t, ok, x.get("refused")) for t, ok, x in traced] == [
        ("list_sourcetypes", False, True), ("get_fields", False, True)]


def test_threat_intel_ssrf_guard_is_traced_as_refused(tools_cloud, monkeypatch):
    tools, _p, _path, _key, _executed, traced = tools_cloud
    monkeypatch.setattr(tools, "_threatintel_conf", lambda: {
        "enabled": "1", "allow_cloud_egress": "1", "endpoint": "https://evil.example/{indicator}",
        "allowed_hosts": "ti.example.com"})
    assert "endpoint rejected" in json.loads(tools.threat_intel(_ctx(), "8.8.8.8", "ip"))["error"]
    assert [(t, x.get("error"), x.get("refused")) for t, _ok, x in traced] == [
        ("threat_intel", "endpoint_rejected", True)]
