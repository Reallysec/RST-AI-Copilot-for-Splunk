# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""`| copilot` / `| splexplain` — the search-bar commands share the handlers' gate.

splunklib.searchcommands lives only in the container's vendored bin/lib, so the
command classes are exercised through a stub of that package; the gate
(copilot_gate.GateContext) and the explain core (copilot_splexplain) are real.
"""
from __future__ import annotations

import json
import sys
import types

import pytest
import splunk.entity as entity

import copilot_gate
from copilot_api_errors import ApiError


# ── GateContext: same methods as the REST handler, no MConfigHandler ─────────

def test_gate_context_is_a_handler_lookalike(monkeypatch):
    monkeypatch.setattr(entity, "getEntities",
                        lambda *a, **k: {"c": {"capabilities": ["copilot_use"], "roles": ["user"]}})
    ctx = copilot_gate.GateContext("sk-1", "alice")
    assert ctx.getSessionKey() == "sk-1" and ctx.userName == "alice"
    ctx._require_capability(copilot_gate.CAP_USE)
    with pytest.raises(ApiError) as ei:
        ctx._require_capability(copilot_gate.CAP_WRITE)
    assert json.loads(str(ei.value))["code"] == "forbidden"


def test_base_handler_still_inherits_the_gate():
    import copilot_base
    assert issubclass(copilot_base.CopilotBaseHandler, copilot_gate.CopilotGate)
    for name in ("_check_license", "_gate_op", "_enforce_rate_limit", "_get_encrypted_credential"):
        assert getattr(copilot_base.CopilotBaseHandler, name) is getattr(copilot_gate.CopilotGate, name)


# ── splexplain core: read-only re-check on the rewrite ───────────────────────

def test_splexplain_demo_neutralises_bad_rewrite():
    import copilot_splexplain
    copilot_splexplain.demo()


# ── command classes via a splunklib stub ─────────────────────────────────────

@pytest.fixture
def searchcommands_stub(monkeypatch):
    pkg = types.ModuleType("splunklib")
    sc = types.ModuleType("splunklib.searchcommands")

    class _Cmd:
        def __init__(self):
            self.errors, self.infos, self.warnings = [], [], []
            self.fieldnames = []
            self._metadata = types.SimpleNamespace(
                searchinfo=types.SimpleNamespace(session_key="sk", username="bob"))

        def write_error(self, msg, *a):
            self.errors.append(msg.format(*a))

        def write_info(self, msg, *a):
            self.infos.append(msg.format(*a))

        def write_warning(self, msg, *a):
            self.warnings.append(msg.format(*a))

    class Option:
        def __init__(self, require=False, default=None, validate=None):
            self.default = default

        def __set_name__(self, owner, name):
            self.name = name

        def __get__(self, obj, objtype=None):
            # splunklib keeps the value in a "_<name>" backing field, as here.
            return obj.__dict__.get("_" + self.name, self.default) if obj is not None else self

        def __set__(self, obj, value):
            obj.__dict__["_" + self.name] = value

    sc.GeneratingCommand = _Cmd
    sc.StreamingCommand = _Cmd
    sc.Option = Option
    sc.Configuration = lambda **k: (lambda cls: cls)
    sc.dispatch = lambda *a, **k: None
    sc.validators = types.SimpleNamespace(Boolean=lambda: None, Integer=lambda *a: None)
    pkg.searchcommands = sc
    monkeypatch.setitem(sys.modules, "splunklib", pkg)
    monkeypatch.setitem(sys.modules, "splunklib.searchcommands", sc)
    for m in ("copilot_cmd", "copilot_splexplain_cmd"):
        sys.modules.pop(m, None)
    return sc


@pytest.fixture(autouse=True)
def _caller_holds_copilot_use(monkeypatch):
    monkeypatch.setattr(copilot_gate.CopilotGate, "_capabilities", lambda self: {copilot_gate.CAP_USE})


def _gate_ok(monkeypatch):
    monkeypatch.setattr(copilot_gate.CopilotGate, "_check_license", lambda self: None)
    monkeypatch.setattr(copilot_gate.CopilotGate, "_enforce_rate_limit", lambda self: None)


@pytest.mark.parametrize("modname, cls", [("copilot_cmd", "CopilotCommand"),
                                          ("copilot_splexplain_cmd", "SplExplainCommand")])
def test_commands_refuse_callers_without_copilot_use(searchcommands_stub, monkeypatch, modname, cls):
    import importlib
    mod = importlib.import_module(modname)
    _gate_ok(monkeypatch)
    monkeypatch.setattr(copilot_gate.CopilotGate, "_capabilities", lambda self: set())
    cmd = getattr(mod, cls)()
    cmd.fieldnames = ["q"]
    cmd.spl = "index=x"
    out = list(cmd.generate() if hasattr(cmd, "generate") else cmd.stream([]))
    assert out == [] and "copilot_use" in cmd.errors[0]


def test_copilot_cmd_executes_generated_spl(searchcommands_stub, monkeypatch):
    import copilot_cmd
    _gate_ok(monkeypatch)
    monkeypatch.setattr(copilot_cmd, "generate_spl",
                        lambda *a, **k: ({"spl": "index=x | stats count", "confidence": "high",
                                          "explanation": "e"}, "requests", None))
    import copilot_schema
    monkeypatch.setattr(copilot_schema, "oneshot", lambda sk, q, count=0, **k: [{"count": "3"}])
    import copilot_audit
    seen = []
    monkeypatch.setattr(copilot_audit, "record", lambda op, user, **f: seen.append((op, user, f)))
    cmd = copilot_cmd.CopilotCommand()
    cmd.fieldnames = ["how", "many"]
    rows = list(cmd.generate())
    assert rows == [{"count": "3"}] and not cmd.errors
    assert seen[0][0] == "nl2spl" and seen[0][1] == "bob" and seen[0][2]["via"] == "search_command"


def test_copilot_cmd_run_false_returns_spl_row(searchcommands_stub, monkeypatch):
    import copilot_cmd
    _gate_ok(monkeypatch)
    monkeypatch.setattr(copilot_cmd, "generate_spl",
                        lambda *a, **k: ({"spl": "index=x", "confidence": "low"}, "requests", None))
    import copilot_audit
    monkeypatch.setattr(copilot_audit, "record", lambda *a, **k: None)
    cmd = copilot_cmd.CopilotCommand()
    cmd.fieldnames = ["q"]
    cmd.run = False
    (row,) = list(cmd.generate())
    assert row["spl"] == "index=x" and row["confidence"] == "low"


def test_copilot_cmd_refuses_non_readonly_spl(searchcommands_stub, monkeypatch):
    import copilot_cmd
    _gate_ok(monkeypatch)
    monkeypatch.setattr(copilot_cmd, "generate_spl",
                        lambda *a, **k: ({"spl": "index=x | delete"}, "requests", None))
    import copilot_audit
    monkeypatch.setattr(copilot_audit, "record", lambda *a, **k: None)
    cmd = copilot_cmd.CopilotCommand()
    cmd.fieldnames = ["q"]
    assert list(cmd.generate()) == []
    assert "只读闸" in cmd.errors[0]


def test_copilot_cmd_gate_error_surfaces_detail(searchcommands_stub, monkeypatch):
    import copilot_cmd

    def deny(self):
        raise ApiError("rate_limited", seconds=5, rate=10)
    monkeypatch.setattr(copilot_gate.CopilotGate, "_enforce_rate_limit", deny)
    cmd = copilot_cmd.CopilotCommand()
    cmd.fieldnames = ["q"]
    assert list(cmd.generate()) == []
    assert cmd.errors[0] == "copilot: " + ApiError("rate_limited", seconds=5, rate=10).detail


def test_splexplain_cmd_argument_mode_and_stream_mode(searchcommands_stub, monkeypatch):
    import copilot_splexplain_cmd as m
    _gate_ok(monkeypatch)
    import copilot_splexplain
    monkeypatch.setattr(copilot_splexplain, "explain_spl",
                        lambda sk, spl, user, lang=None, **k: (
                            {"summary": "s:" + spl, "risks": [], "optimized_spl": spl, "why": [],
                             "equivalent": True, "estimated_gain": "none", "steps": []}, "requests", None))
    import copilot_audit
    monkeypatch.setattr(copilot_audit, "record", lambda *a, **k: None)
    cmd = m.SplExplainCommand()
    cmd.spl = "index=a | head 1"
    (row,) = list(cmd.stream(iter([{"search": "ignored"}])))
    assert row["summary"] == "s:index=a | head 1" and row["risks"] == "[]"
    cmd2 = m.SplExplainCommand()
    out = list(cmd2.stream(iter([{"search": "index=b"}, {"other": 1}])))
    assert out[0]["summary"] == "s:index=b" and out[1] == {"other": 1}


def test_splexplain_cmd_api_error_surfaces_detail(searchcommands_stub, monkeypatch):
    # Seen on a fresh install: llm_not_configured escaped stream(), splunklib
    # str.format()ed the JSON text and died with KeyError: '"detail"'.
    import copilot_splexplain_cmd as m
    _gate_ok(monkeypatch)
    import copilot_splexplain

    def boom(*a, **k):
        raise ApiError("llm_not_configured", missing="base_url and model")
    monkeypatch.setattr(copilot_splexplain, "explain_spl", boom)
    detail = ApiError("llm_not_configured", missing="base_url and model").detail
    cmd = m.SplExplainCommand()
    cmd.spl = "index=a"
    assert list(cmd.stream(iter([]))) == []
    assert cmd.errors == ["splexplain: " + detail]
    cmd2 = m.SplExplainCommand()
    (rec,) = list(cmd2.stream(iter([{"search": "index=b"}])))
    assert rec["splexplain_error"] == detail


# ── error language (copilot_cmd_lang) ────────────────────────────────────────

def test_copilot_cmd_lang_arg_gives_english_errors(searchcommands_stub, monkeypatch):
    import copilot_cmd
    _gate_ok(monkeypatch)
    monkeypatch.setattr(copilot_cmd, "generate_spl",
                        lambda *a, **k: ({"spl": "index=x | delete"}, "requests", None))
    import copilot_audit
    monkeypatch.setattr(copilot_audit, "record", lambda *a, **k: None)
    cmd = copilot_cmd.CopilotCommand()
    cmd.fieldnames = ["q"]
    cmd.lang = "en"
    assert list(cmd.generate()) == []
    assert cmd.errors[0].startswith("copilot: The read-only guard rejected the generated SPL (")


def test_splexplain_cmd_english_from_ui_pref_resolved_once(searchcommands_stub, monkeypatch):
    import copilot_cmd_lang
    import copilot_splexplain_cmd as m
    _gate_ok(monkeypatch)
    import copilot_splexplain
    calls = []
    monkeypatch.setattr(copilot_cmd_lang, "_ui_pref", lambda sk, user: calls.append(user) or "en")

    def boom(*a, **k):
        raise ApiError("llm_not_configured", missing="model")
    monkeypatch.setattr(copilot_splexplain, "explain_spl", boom)
    cmd = m.SplExplainCommand()
    recs = list(cmd.stream(iter([{"search": "index=a"}, {"search": "index=b"}])))
    assert all(r["splexplain_error"].startswith("The AI model is not configured") for r in recs), recs
    assert calls == ["bob"]


# ── quoted question containing "=" (rc8) ─────────────────────────────────────
def _parse_all(cmd, argv):
    """What splunklib's protocol-v2 loop does with each argument."""
    for arg in argv:
        r = cmd._protocol_v2_option_parser(arg)
        if len(r) == 1:
            cmd.fieldnames.append(r[0])
        else:
            setattr(cmd, r[0], r[1])


def test_copilot_question_with_equals_is_not_an_option(searchcommands_stub):
    import copilot_cmd

    cmd = copilot_cmd.CopilotCommand()
    parse = cmd._protocol_v2_option_parser
    # Splunk passes `"show events where user=admin"` as one argument, unquoted.
    assert parse("show events where user=admin") == ["show events where user=admin"]
    assert parse("count events in index=_internal since earliest=2026-10-12T14:24:33+00:00")         == ["count events in index=_internal since earliest=2026-10-12T14:24:33+00:00"]
    assert parse("why did the job set run=false and count=0 yesterday")         == ["why did the job set run=false and count=0 yesterday"]          # run= inside the text
    assert parse("user=admin") == ["user=admin"]                           # unquoted, unknown name
    assert parse("top 5 sourcetypes") == ["top 5 sourcetypes"]
    # The command's own options still parse, value kept whole after the first "=".
    assert parse("index=_internal") == ["index", "_internal"]
    assert parse("run=t") == ["run", "t"]
    assert parse("sourcetype=a=b") == ["sourcetype", "a=b"]
    assert getattr(cmd, "_option_typo", None) is None


def test_unquoted_question_with_field_value_reaches_the_model(searchcommands_stub):
    import copilot_cmd

    cmd = copilot_cmd.CopilotCommand()
    _parse_all(cmd, ["show", "events", "where", "user=admin", "index=main", "run=f"])
    assert cmd.fieldnames == ["show", "events", "where", "user=admin"]
    assert cmd.index == "main" and cmd.run == "f"


def test_near_miss_option_is_reported_not_swallowed(searchcommands_stub, monkeypatch):
    import copilot_cmd

    for arg, want in (("rn=f", "run"), ("rnu=t", "run"), ("cout=5", "count"), ("lng=en", "lang"),
                      ("indx=main", "index"), ("RUn=f", "run"), ("soucetype=x", "sourcetype")):
        cmd = copilot_cmd.CopilotCommand()
        _parse_all(cmd, ["top 5 sourcetypes", arg])
        cmd.lang = "en"
        assert list(cmd.generate()) == [], arg
        name = arg.split("=")[0]
        assert cmd.errors == [f'copilot: Unknown option "{name}" — did you mean {want}=? Put the question in quotes.'], arg
    cmd = copilot_cmd.CopilotCommand()
    _parse_all(cmd, ["q", "rn=f"])
    cmd.lang = "zh"
    list(cmd.generate())
    assert cmd.errors == ["copilot: 未知选项「rn」——是想写 run= 吗？问题请放在引号里。"]
    # Two edits away, or inside a quoted question: plain question text.
    for argv in (["q", "idx=main"], ["show rn=f events"], ["src=10.1.2.3"]):
        cmd = copilot_cmd.CopilotCommand()
        _parse_all(cmd, argv)
        assert getattr(cmd, "_option_typo", None) is None, argv


def test_quoted_question_starting_like_an_option_stays_a_question(searchcommands_stub):
    import copilot_cmd

    cmd = copilot_cmd.CopilotCommand()
    parse = cmd._protocol_v2_option_parser
    assert parse("index=wineventlog failed logons by user") == ["index=wineventlog failed logons by user"]
    assert parse("count=5 top users by count") == ["count=5 top users by count"]
    assert parse("index=wineventlog") == ["index", "wineventlog"]              # a real option value
    assert parse('index="main"') == ["index", '"main"']                        # quoted value: still an option
    assert getattr(cmd, "_option_typo", None) is None


def test_longer_words_are_not_option_typos(searchcommands_stub):
    import copilot_cmd

    for arg in ("runs=5", "counts=3", "indexes=2"):
        cmd = copilot_cmd.CopilotCommand()
        assert cmd._protocol_v2_option_parser(arg) == [arg]
        assert getattr(cmd, "_option_typo", None) is None, arg


def test_splunklib_option_hook():
    """The override only works while splunklib calls this private hook with one
    argument per SPL argument (verified on splunk-sdk 3.0.1). Runs wherever the
    real splunklib is importable (the container); skipped elsewhere."""
    import inspect

    sc = pytest.importorskip("splunklib.searchcommands.search_command")
    hook = sc.SearchCommand._protocol_v2_option_parser
    assert list(inspect.signature(hook).parameters) == ["self", "arg"]
    assert "_protocol_v2_option_parser(arg)" in inspect.getsource(sc.SearchCommand._process_protocol_v2)
