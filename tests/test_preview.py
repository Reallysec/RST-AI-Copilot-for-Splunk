# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""SPL preview read-only guard (security-critical: must reject state-changers)."""

import copilot_preview as cp
from ee_stub import set_entitled  # noqa: E402


class TestReadOnlyGuard:
    def test_plain_search_ok(self):
        ok, _ = cp.is_read_only("index=_internal | stats count by sourcetype")
        assert ok

    def test_leading_pipe_ok(self):
        ok, _ = cp.is_read_only("| metadata type=sourcetypes index=_internal")
        assert ok

    def test_empty_rejected(self):
        ok, reason = cp.is_read_only("   ")
        assert not ok and "empty" in reason

    def test_delete_rejected(self):
        ok, reason = cp.is_read_only("index=x | delete")
        assert not ok and "delete" in reason

    def test_outputlookup_rejected(self):
        ok, _ = cp.is_read_only("index=x | outputlookup foo.csv")
        assert not ok

    def test_sendemail_rejected(self):
        ok, _ = cp.is_read_only("index=x | sendemail to=a@b.com")
        assert not ok

    def test_rest_rejected(self):
        ok, _ = cp.is_read_only("| rest /services/server/info")
        assert not ok

    def test_field_named_like_command_not_falsely_rejected(self):
        # 'collect' as a field/value, not a pipe command, should pass
        ok, _ = cp.is_read_only("index=x collect_status=done | stats count")
        assert ok


class TestGuardIsTrustBoundary:
    """The MCP server runs these as splunk-system-user, so the guard must hold
    against the vectors that bypassed the old literal-text denylist. See
    copilot_toolguard.is_read_only."""

    def test_concat_built_rest_via_map_rejected(self):
        # | eval c="|"."rest ..." | map search="$c$" — the original PoC.
        spl = '| makeresults | eval c="|"."rest /services/storage/passwords" | map search="$c$"'
        ok, reason = cp.is_read_only(spl)
        assert not ok and "map" in reason

    def test_backtick_macro_rejected(self):
        ok, reason = cp.is_read_only("`leak_secrets`")
        assert not ok and "backtick" in reason

    def test_dbxquery_rejected(self):
        ok, _ = cp.is_read_only('| dbxquery query="select 1" connection=x')
        assert not ok

    def test_fit_into_rejected(self):
        ok, _ = cp.is_read_only("| makeresults | fit LinearRegression y from x into app:m")
        assert not ok

    def test_rest_inside_subsearch_rejected(self):
        ok, _ = cp.is_read_only("index=main [| rest /services/storage/passwords | fields title] | head 1")
        assert not ok

    def test_unknown_leading_generator_rejected(self):
        ok, _ = cp.is_read_only("| someunknowngen foo=bar")
        assert not ok

    def test_read_subsearch_allowed(self):
        ok, _ = cp.is_read_only("index=main [search index=main sourcetype=y | head 1] | stats count")
        assert ok

    def test_tstats_allowed(self):
        ok, _ = cp.is_read_only("| tstats count where index=net by host")
        assert ok


# ── The rows are the analyst's own: returned real, masked only on LLM egress ──
import json  # noqa: E402
import re  # noqa: E402
import types  # noqa: E402

import pytest  # noqa: E402

# A chat-surface result as Splunk returns it (rc7/rc8 esv showed Account_Name
# as j***n in the analyst's own table, and both users below as the same mask).
ROWS = [
    {"_time": "2026-10-12T13:38:49.000+00:00", "Account_Name": "j.chen", "src_ip": "10.10.20.57",
     "host": "WS-FIN-07", "signature": "Encoded PowerShell"},
    {"_time": "2026-10-12T13:41:02.000+00:00", "Account_Name": "jason", "src_ip": "10.10.20.99",
     "host": "WS-FIN-07", "signature": "Encoded PowerShell"},
]
REAL = ("j.chen", "jason", "10.10.20.57", "10.10.20.99")


class _Conf:
    def __init__(self):
        self.data = {}

    def append(self, k, v):
        self.data[k] = v


def test_preview_returns_the_rows_unmasked(monkeypatch):
    monkeypatch.setattr(cp, "oneshot", lambda *a, **k: [dict(r) for r in ROWS])
    out = cp.run_preview("sk", "index=rst_wp | table Account_Name src_ip host", cap=5)
    assert out["ok"] and out["rows"] == ROWS and out["row_count"] == 2


def test_preview_still_refuses_and_caps(monkeypatch):
    monkeypatch.setattr(cp, "oneshot", lambda *a, **k: [dict(ROWS[0])] * 3)
    assert cp.run_preview("sk", "index=x | delete")["ok"] is False
    out = cp.run_preview("sk", "index=x", cap=2)
    assert out["capped"] and len(out["rows"]) == 2


def _placeholders(prompt):
    return re.findall(r"[^\s\"',:\[\]{}]+#\d+", prompt)


@pytest.mark.parametrize("mode", ["cloud", "private"])
def test_explain_result_from_preview_rows_sends_no_real_value(monkeypatch, mode):
    import copilot_explain_handler as H
    sent = {}
    monkeypatch.setattr(H, "get_masking_mode", lambda sk: mode)
    monkeypatch.setattr(H, "load_llm_config", lambda sk: {"model": "x"})
    monkeypatch.setattr(H, "audit_record", lambda *a, **k: None)
    monkeypatch.setattr(H.copilot_analysis, "record", lambda *a, **k: None)

    def chat(sk, system, user_prompt, cfg, **k):
        sent["prompt"] = user_prompt
        # The model names the accounts by the placeholders it was given.
        return {"summary": " / ".join(_placeholders(user_prompt))}, "requests", None
    monkeypatch.setattr(H.copilot_router, "chat_json", chat)
    h = H.CopilotExplainHandler.__new__(H.CopilotExplainHandler)
    h.getSessionKey = lambda: "sk"
    h.userName = "alice"
    h._enforce_rate_limit = lambda: None
    args = {"op": "explain_result", "question": "powershell on WS-FIN-07",
            "spl": 'search index=rst_wp Account_Name="j.chen" OR src_ip="10.10.20.99"',
            "sample_rows": json.dumps(ROWS)}
    h.callerArgs = type("A", (), {"data": {k: [v] for k, v in args.items()}})()
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    for v in REAL:
        assert v not in sent["prompt"], (mode, v)
    summary = json.loads(conf["result"].data["analysis"])["summary"]
    for v in REAL:                                   # every placeholder restored for the analyst
        assert v in summary, (mode, v, summary)
    assert "#" not in summary


# Clustered by the auto-detected entity: src_ip for the chat rows (10.10.20.57 /
# .99 were both 10.10.20.x masked), user for CIM rows (j.chen / jason: j***n).
USER_ROWS = [{"signature": "Encoded PowerShell", "user": "j.chen"},
             {"signature": "Encoded PowerShell", "user": "jason"}]


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("rows,entities", [(ROWS, ["10.10.20.57", "10.10.20.99"]), (USER_ROWS, ["j.chen", "jason"])])
def test_triage_from_preview_rows_sends_no_real_value_and_keeps_entities_apart(monkeypatch, mode, rows, entities):
    import copilot_triage_handler as T
    sent = {}
    h = object.__new__(T.CopilotTriageHandler)
    h.callerArgs = types.SimpleNamespace(data={"alerts": [json.dumps(rows)]})
    h.userName = "a"
    for name in ("_require_capability", "_enforce_rate_limit"):
        monkeypatch.setattr(T.CopilotTriageHandler, name, lambda self, *a: None, raising=False)
    monkeypatch.setattr(T.CopilotTriageHandler, "getSessionKey", lambda self: "sk", raising=False)
    monkeypatch.setattr(T, "TRIAGE_SYSTEM_PROMPT", "")
    monkeypatch.setattr(T, "build_triage_prompt", lambda x: json.dumps(x))
    monkeypatch.setattr(T, "get_masking_mode", lambda sk: mode)
    monkeypatch.setattr(T, "load_llm_config", lambda sk: {})
    monkeypatch.setattr(T.copilot_bootstrap, "agentic_available", lambda: False)
    monkeypatch.setattr(T, "KVStore", lambda sk: None)
    monkeypatch.setattr(T.copilot_enrich, "asset_context_block", lambda *a: None)
    monkeypatch.setattr(T.copilot_analysis, "record", lambda *a, **k: None)
    monkeypatch.setattr(T, "audit_record", lambda *a, **k: None)

    def chat(sk, system, prompt, cfg, **k):
        sent["prompt"] = prompt
        return {"clusters": [{"cluster_id": c["cluster_id"], "severity": "high", "priority_rank": i + 1,
                              "recommendation": f"reset {c['entity']}"}
                             for i, c in enumerate(json.loads(prompt))]}, "requests", None
    monkeypatch.setattr(T.copilot_router, "chat_json", chat)

    res = _Conf()
    h.handleCreate({"result": res})
    for v in REAL:
        assert v not in sent["prompt"], (mode, v)
    clusters = json.loads(res.data["clusters"])
    assert sorted(c["entity"] for c in clusters) == entities              # one cluster each
    assert sorted(c["recommendation"] for c in clusters) == [f"reset {e}" for e in entities]  # restored


def test_masked_rows_did_merge_distinct_users():
    """Why the preview stopped masking: the lossy cloud mask is one value for
    two users, so triage on masked rows saw one entity."""
    import copilot_masking
    import copilot_triage
    masked = copilot_masking.mask_spl_rows("index=x", USER_ROWS, "cloud")
    assert len(copilot_triage.cluster_alerts(masked)) == 1
    assert len(copilot_triage.cluster_alerts(USER_ROWS)) == 2


# ── rev-unmask HIGH: renamed / derived columns keep their provenance at egress ──
# The preview used to mask by SPL provenance (mask_spl_rows); now every hand-off
# that sends chat rows to the model does, from the turn's SPL. Without the SPL
# (old client, edited request) the columns are masked strictly (fail closed).
PROV_CASES = [
    ("renamed user", "index=wp | stats count by user | rename user AS who",
     [{"who": "j.chen", "count": "3"}, {"who": "jason", "count": "1"}], ["j.chen", "jason"]),
    ("values() AS", "index=wp | stats values(user) AS users by src",
     [{"users": ["j.chen", "jason"], "src": "10.10.20.57"}], ["j.chen", "jason", "10.10.20.57"]),
    ("values() without AS", "index=wp | stats values(user) by host",
     [{"values(user)": ["j.chen", "jason"], "host": "WS-FIN-07"}], ["j.chen", "jason"]),
    ("eval copy", "index=wp | eval who=user, actor=coalesce(src_user, 'dest_user') | table who actor",
     [{"who": "j.chen", "actor": "jason"}], ["j.chen", "jason"]),
    ("table after rename", "index=wp | rename user AS u, src_ip AS origin | table u origin",
     [{"u": "j.chen", "origin": "10.10.20.99"}], ["j.chen", "10.10.20.99"]),
    ("lookup output", "index=wp | lookup identities uid OUTPUT full_name AS owner_display",
     [{"owner_display": "Jason Lee", "host": "WS-FIN-07"}], ["Jason Lee"]),
    ("renamed secret", "index=wp | rename password AS pw_field | table pw_field user",
     [{"pw_field": "Hunter22!x", "user": "jason"}], ["Hunter22!x", "jason"]),
    ("no SPL", None, [{"who": "j.chen", "owner_display": "Jason Lee"}], ["j.chen", "Jason Lee"]),
    # rev-preview: an unknown column is still ranked by its own name (HIGH-1) …
    ("no SPL, secret names", None, [{"token": "abc/def:ghi", "client_secret": "s3cr/et:val"}],
     ["abc/def:ghi", "s3cr/et:val"]),
    ("inputlookup secrets", "| inputlookup creds.csv", [{"token": "abc/def:ghi", "client_secret": "s3cr/et:val"}],
     ["abc/def:ghi", "s3cr/et:val"]),
    ("no SPL, long name", None, [{"who": "Maria de la Cruz Lopez"}], ["Maria de la Cruz Lopez"]),
    # … wildcard / quoted renames, nested functions, _raw and untracked commands (MEDIUM-2) …
    ("wildcard rename", "index=wp | rename user* AS who* | table who", [{"who": "j.chen"}], ["j.chen"]),
    ("quoted rename target", 'index=wp | rename user AS "Who Did It" | table "Who Did It"',
     [{"Who Did It": "j.chen"}], ["j.chen"]),
    ("quoted rename source", 'index=wp | rename "user" AS who | table who', [{"who": "j.chen"}], ["j.chen"]),
    ("quoted stats AS", 'index=wp | stats values(user) AS "Seen By" by host',
     [{"Seen By": ["j.chen", "jason"], "host": "WS-FIN-07"}], ["j.chen", "jason"]),
    ("nested function", "index=wp | stats values(eval(lower(user))) AS u by host",
     [{"u": ["j.chen", "jason"], "host": "WS-FIN-07"}], ["j.chen", "jason"]),
    ("from _raw", 'index=wp | eval who=mvindex(split(_raw," "),1) | table who', [{"who": "jason"}], ["jason"]),
    ("strcat", 'index=wp | strcat user " " host combo | table combo', [{"combo": "jason WS-FIN-07"}], ["jason"]),
    # A lookup with OUTPUT after an untraceable command keeps the pipeline opaque (HIGH-9).
    ("inputlookup then lookup", "| inputlookup people.csv | lookup assets ip OUTPUT owner",
     [{"who": "j.chen", "owner": "Jason Lee"}], ["j.chen", "Jason Lee"]),
    ("strcat then lookup", 'index=wp | strcat user " " host who | lookup assets ip OUTPUT owner',
     [{"who": "jason WS-FIN-07", "owner": "Jason Lee"}], ["jason", "Jason Lee"]),
    ("xmlkv then lookup", "index=wp | xmlkv | lookup assets ip OUTPUT owner",
     [{"who": "j.chen", "owner": "Jason Lee"}], ["j.chen", "Jason Lee"]),
    # Known-output commands pass the columns through (MEDIUM-10): a user column after them is still masked.
    ("transaction", "index=wp | transaction user maxspan=5m | table user duration eventcount",
     [{"user": "j.chen", "duration": "12", "eventcount": "3"}], ["j.chen"]),
    ("convert AS", "index=wp | convert ctime(_time) AS t auto(user) AS who | table t who",
     [{"t": "10/12/2026 13:38:49", "who": "jason"}], ["jason"]),
    ("strcat sources", 'index=wp | strcat user "@" host combo | table combo',
     [{"combo": "jason@WS-FIN-07"}], ["jason"]),
    ("spath output", "index=wp | spath input=_raw path=actor.display output=actor | table actor",
     [{"actor": "Jason Lee"}], ["Jason Lee"]),
    ("iplocation prefix", "index=wp | iplocation prefix=geo_ src_ip | table user geo_City src_ip",
     [{"user": "j.chen", "geo_City": "Singapore", "src_ip": "10.10.20.57"}], ["j.chen", "10.10.20.57"]),
    ("nomv", "index=wp | stats values(user) AS users by host | nomv users",
     [{"users": "j.chen jason", "host": "WS-FIN-07"}], ["j.chen", "jason"]),
    # A quoted lookup alias is the whole quoted name (MEDIUM-13).
    ("lookup quoted alias", 'index=x | lookup ids uid OUTPUT full_name AS "Display Label"',
     [{"Display Label": "Jason Lee"}], ["Jason Lee"]),
    ("lookup quoted field and alias", 'index=x | lookup ids uid OUTPUT "full name" AS "Display Label"',
     [{"Display Label": "Jason Lee"}], ["Jason Lee"]),
    ("strcat from _raw", 'index=wp | strcat allrequired=t _raw " " host blob | table blob',
     [{"blob": "jason WS-FIN-07"}], ["jason"]),
    ("spath path= without output", "index=wp | spath input=payload path=actor.user | table actor.user",
     [{"actor.user": "j.chen"}], ["j.chen"]),
    # fieldformat is traced like eval (LOW-14); known outputs extend earlier provenance (LOW-15).
    ("fieldformat from user", "index=wp | fieldformat who=user | table who", [{"who": "j.chen"}], ["j.chen"]),
    ("eval then iplocation", "index=wp | eval City=user | iplocation src_ip | table City",
     [{"City": "j.chen"}], ["j.chen"]),
    ("addtotals onto a user column", "index=wp | eval sum=user | addtotals fieldname=sum | table sum",
     [{"sum": "jason"}], ["jason"]),
    # After an opaque command a column derived from an untraced one is still unknown (HIGH-16).
    ("opaque then rename", "| inputlookup people.csv | rename who AS w", [{"w": "j.chen"}], ["j.chen"]),
    ("opaque then eval", "| inputlookup people.csv | eval who=lower(who)", [{"who": "j.chen"}], ["j.chen"]),
    ("opaque then values AS", "| inputlookup people.csv | stats values(who) AS w by dept",
     [{"w": ["j.chen", "jason"], "dept": "fin"}], ["j.chen", "jason"]),
    ("opaque then values()", "| inputlookup people.csv | stats values(who) by dept",
     [{"values(who)": ["j.chen", "jason"], "dept": "fin"}], ["j.chen", "jason"]),
    ("opaque then strcat", '| inputlookup people.csv | strcat who "-" x combo', [{"combo": "j.chen-7"}], ["j.chen"]),
    ("opaque then fieldformat", "| inputlookup people.csv | fieldformat who=upper(who)", [{"who": "J.CHEN"}], ["J.CHEN"]),
    ("opaque then iplocation", "| inputlookup people.csv | iplocation ip | table City", [{"City": "jason"}], ["jason"]),
    # … and a safe name the SPL created is not safe (MEDIUM-3).
    ("lookup into a safe name", "index=wp | lookup identities uid OUTPUT full_name AS description",
     [{"description": "Jason Lee", "host": "WS-FIN-07"}], ["Jason Lee"]),
]
REDACTED = {"Hunter22!x", "abc/def:ghi", "s3cr/et:val"}
PROV_IDS = [c[0] for c in PROV_CASES]


def _llm_echo(sent, key="prompt", reply=lambda p: {"summary": "echo " + " / ".join(_placeholders(p))}):
    def chat(sk, system, prompt, cfg, **k):
        sent[key] = prompt
        return reply(prompt), "requests", None
    return chat


def _explain_handler(monkeypatch, mode, args):
    import copilot_explain_handler as H
    sent = {}
    monkeypatch.setattr(H, "get_masking_mode", lambda sk: mode)
    monkeypatch.setattr(H, "load_llm_config", lambda sk: {"model": "x"})
    monkeypatch.setattr(H, "audit_record", lambda *a, **k: None)
    monkeypatch.setattr(H.copilot_analysis, "record", lambda *a, **k: None)
    monkeypatch.setattr(H.copilot_router, "chat_json", _llm_echo(sent))
    h = H.CopilotExplainHandler.__new__(H.CopilotExplainHandler)
    h.getSessionKey = lambda: "sk"
    h.userName = "alice"
    h._enforce_rate_limit = lambda: None
    h.callerArgs = type("A", (), {"data": {k: [v] for k, v in args.items() if v is not None}})()
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    return sent["prompt"], json.loads(conf["result"].data["analysis"])["summary"]


def _restorable(secrets):
    return [s for s in secrets if s not in REDACTED]   # a secret is [REDACTED], never restored


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("name,spl,rows,secrets", PROV_CASES, ids=PROV_IDS)
def test_explain_results_masks_by_provenance(monkeypatch, mode, name, spl, rows, secrets):
    if spl is None:
        pytest.skip("explain_result requires its spl")
    prompt, summary = _explain_handler(monkeypatch, mode, {
        "op": "explain_result", "question": "q", "spl": spl, "sample_rows": json.dumps(rows)})
    for v in secrets:
        assert v not in prompt, (mode, name, v)
    for v in _restorable(secrets):
        assert v in summary, (mode, name, v, summary)


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("name,spl,rows,secrets", PROV_CASES, ids=PROV_IDS)
def test_row_explain_from_a_result_masks_by_provenance(monkeypatch, mode, name, spl, rows, secrets):
    for row in rows:
        mine = [v for v in secrets if v in json.dumps(row)]
        prompt, summary = _explain_handler(monkeypatch, mode, {
            "op": "explain", "event": json.dumps(row), "from_result": "1", "result_spl": spl})
        for v in mine:
            assert v not in prompt, (mode, name, v)
        for v in _restorable(mine):
            assert v in summary, (mode, name, v, summary)


def test_row_explain_without_the_result_flag_is_unchanged(monkeypatch):
    # An event explained from another page (alerts) keeps the plain masking:
    # a field named who is not a user field there.
    prompt, _ = _explain_handler(monkeypatch, "cloud", {"op": "explain", "event": json.dumps({"who": "j.chen"})})
    assert "j.chen" in prompt


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("name,spl,rows,secrets", PROV_CASES, ids=PROV_IDS)
def test_investigate_from_a_result_masks_by_provenance(monkeypatch, mode, name, spl, rows, secrets):
    import copilot_investigate_handler as IH
    sent = {}
    data = {"alert": [json.dumps(rows[0])], "from_result": ["1"]}
    if spl:
        data["result_spl"] = [spl]
    h = object.__new__(IH.CopilotInvestigateHandler)
    h.callerArgs = types.SimpleNamespace(data=data)
    h.userName = "a"
    for attr in ("_require_capability", "_enforce_rate_limit"):
        monkeypatch.setattr(IH.CopilotInvestigateHandler, attr, lambda self, *a: None, raising=False)
    monkeypatch.setattr(IH.CopilotInvestigateHandler, "getSessionKey", lambda self: "sk", raising=False)
    monkeypatch.setattr(IH, "INVESTIGATE_SYSTEM_PROMPT", "")
    monkeypatch.setattr(IH, "build_investigate_prompt", lambda a, c, s: f"{a}\n{c}")
    set_entitled(monkeypatch, lambda sk, f: True)
    monkeypatch.setattr(IH, "get_masking_mode", lambda sk: mode)
    monkeypatch.setattr(IH, "load_llm_config", lambda sk: {})
    monkeypatch.setattr(IH.copilot_bootstrap, "agentic_available", lambda: False)
    monkeypatch.setattr(IH, "KVStore", lambda sk: None)
    monkeypatch.setattr(IH.copilot_enrich, "asset_context_block", lambda *a: None)
    monkeypatch.setattr(IH.copilot_analysis, "record", lambda *a, **k: None)
    monkeypatch.setattr(IH, "audit_record", lambda *a, **k: None)
    monkeypatch.setattr(IH.copilot_router, "chat_json", _llm_echo(sent))
    res = _Conf()
    h.handleCreate({"result": res})
    mine = [v for v in secrets if v in json.dumps(rows[0])]
    for v in mine:
        assert v not in sent["prompt"], (mode, name, v)
    summary = json.loads(res.data["analysis"])["summary"]
    for v in _restorable(mine):
        assert v in summary, (mode, name, v, summary)


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("name,spl,rows,secrets", PROV_CASES, ids=PROV_IDS)
def test_triage_from_a_result_masks_by_provenance(monkeypatch, mode, name, spl, rows, secrets):
    import copilot_triage_handler as T
    sent = {}
    alerts = [dict(r, signature="Encoded PowerShell") for r in rows]
    data = {"alerts": [json.dumps(alerts)], "from_result": ["1"]}
    if spl:
        data["result_spl"] = [spl]
    h = object.__new__(T.CopilotTriageHandler)
    h.callerArgs = types.SimpleNamespace(data=data)
    h.userName = "a"
    for attr in ("_require_capability", "_enforce_rate_limit"):
        monkeypatch.setattr(T.CopilotTriageHandler, attr, lambda self, *a: None, raising=False)
    monkeypatch.setattr(T.CopilotTriageHandler, "getSessionKey", lambda self: "sk", raising=False)
    monkeypatch.setattr(T, "TRIAGE_SYSTEM_PROMPT", "")
    monkeypatch.setattr(T, "build_triage_prompt", lambda x: json.dumps(x))
    monkeypatch.setattr(T, "get_masking_mode", lambda sk: mode)
    monkeypatch.setattr(T, "load_llm_config", lambda sk: {})
    monkeypatch.setattr(T.copilot_bootstrap, "agentic_available", lambda: False)
    monkeypatch.setattr(T, "KVStore", lambda sk: None)
    monkeypatch.setattr(T.copilot_enrich, "asset_context_block", lambda *a: None)
    monkeypatch.setattr(T.copilot_analysis, "record", lambda *a, **k: None)
    monkeypatch.setattr(T, "audit_record", lambda *a, **k: None)
    monkeypatch.setattr(T.copilot_router, "chat_json", _llm_echo(sent, reply=lambda p: {"clusters": [
        {"cluster_id": c["cluster_id"], "severity": "high", "priority_rank": 1,
         "recommendation": " / ".join(_placeholders(json.dumps(c)))} for c in json.loads(p)]}))
    res = _Conf()
    h.handleCreate({"result": res})
    for v in secrets:
        assert v not in sent["prompt"], (mode, name, v)
    recs = " ".join(c["recommendation"] for c in json.loads(res.data["clusters"]))
    assert "#" not in recs                                     # every placeholder restored


def test_mask_spl_rows_without_spl_fails_closed_but_keeps_known_fields():
    import copilot_masking
    row = {"who": "j.chen", "host": "WS-FIN-07", "EventCode": "4688", "count": "3", "_id": "abc123",
           "Process_Command_Line": "powershell.exe -nop -w hidden", "_time": "2026-10-12T13:38:49.000+00:00"}
    out = copilot_masking.mask_spl_rows(None, [row], "cloud")[0]
    assert out["who"] == "j***n"
    assert {k: out[k] for k in row if k != "who"} == {k: v for k, v in row.items() if k != "who"}


@pytest.mark.parametrize("mode", ["cloud", "private"])
def test_a_count_of_users_is_a_number_not_a_user(monkeypatch, mode):
    # MEDIUM-4: dc(user) AS n_users is a count; sent as is, not as a user token.
    prompt, _ = _explain_handler(monkeypatch, mode, {
        "op": "explain_result", "question": "q", "spl": "index=wp | stats dc(user) AS n_users count AS n_events by host",
        "sample_rows": json.dumps([{"n_users": "2", "n_events": "7", "host": "WS-FIN-07"}])})
    assert '"n_users": "2"' in prompt and '"n_events": "7"' in prompt


def test_provenance_traces_quoted_nested_and_raw_and_fails_closed_on_untracked_commands():
    import copilot_masking as m
    defs, opaque = m.spl_provenance('index=wp | stats values(eval(lower(user))) AS u dc(src) AS n '
                                    '| rename u AS "Who Did It" | eval w=mvindex(split(_raw," "),1)')
    assert defs["Who Did It"] == {"user"} and defs["n"] == frozenset() and defs["w"] == {"?"} and not opaque
    for spl in ("index=wp | rename user* AS acct*", "index=wp | xmlkv", "index=wp | extract pairdelim=,"):
        assert m.spl_provenance(spl)[1], spl
    assert m.spl_provenance('index=wp | strcat user "@" host combo')[0]["combo"] == {"user", "host"}
    assert not m.spl_provenance("index=wp | where x>1 | dedup user | sort - _time | table user | head 5")[1]


def test_triage_samples_get_the_field_name_pass_too(monkeypatch):
    # The final mask_doc pass on chat-result samples (like explain's mask_text):
    # with provenance masking out of the way it alone redacts a secret-named
    # column, and the placeholders provenance makes aren't tokenised twice.
    import copilot_masking
    import copilot_triage
    real = copilot_masking.mask_spl_rows
    # Provenance that misses api_key but masks the rest.
    monkeypatch.setattr(copilot_masking, "mask_spl_rows", lambda spl, rows, mode: [
        {k: v if k == "api_key" else real(spl, [{k: v}], mode)[0][k] for k, v in r.items()} for r in rows])
    vault = copilot_masking.begin_vault("cloud")
    try:
        rows = [{"signature": "x", "user": "j.chen", "api_key": "abc/def:ghi"}]
        out = copilot_triage.build_llm_input(copilot_triage.cluster_alerts(rows), "cloud", result_spl="index=wp")
        sample = out[0]["samples"][0]
        assert sample["api_key"] == "[REDACTED]" and sample["user"].count("#") == 1
        assert vault.unmask_text(sample["user"]) == "j.chen"
    finally:
        copilot_masking.end_vault()



# MEDIUM-10: commands with known outputs no longer make the whole result opaque.
KNOWN_OUT = [
    ("index=wp | transaction host", {"duration": "12", "eventcount": "3", "closed_txn": "1", "field_match_sum": "2"}),
    ("index=wp | addtotals", {"Total": "42"}),
    ("index=wp | addtotals fieldname=sum_bytes", {"sum_bytes": "42"}),
    ("index=wp | rangemap field=count low=0-5 default=high", {"range": "low"}),
    ("index=wp | iplocation src_ip", {"City": "Singapore", "Country": "Singapore", "lat": "1.29", "lon": "103.85"}),
    ("index=wp | iplocation prefix=geo_ src_ip", {"geo_City": "Singapore", "geo_Region": "Central"}),
    ("index=wp | addinfo", {"info_sid": "scheduler__admin_search_RMD5", "info_min_time": "1791727200.000"}),
    ('index=wp | strcat "level" "-" "3" tag', {"tag": "level-3"}),
    ("index=wp | convert ctime(_time) AS t", {"t": "10/12/2026 13:38:49"}),
    ("index=wp | fieldformat bytes=tostring(bytes, \"commas\")", {"bytes": "1,024"}),
    ("index=wp | makemv delim=\",\" tags | mvcombine tags", {"tags": "a b"}),
    ("index=wp | spath", {"ServiceName": "WinDefend"}),
    ("index=wp | iplocation allfields=true src_ip", {"City": "Singapore", "Continent": "AS", "Timezone": "Asia/Singapore"}),
    ('index=wp | addtotals row=t col=t labelfield=label label="All" fieldname=sum_bytes', {"sum_bytes": "42"}),
    ('index=wp | strcat allrequired=t "level" "-" "3" tag', {"tag": "level-3"}),
]


@pytest.mark.parametrize("spl,clear", KNOWN_OUT, ids=[c[0] for c in KNOWN_OUT])
def test_known_output_commands_keep_new_columns_clear_and_users_masked(spl, clear):
    import copilot_masking as m
    vault = m.begin_vault("cloud")
    try:
        out = m.mask_spl_rows(spl, [dict(clear, user="j.chen", ServiceName="WinDefend")], "cloud")[0]
        assert {k: out[k] for k in clear} == clear and out["ServiceName"] == "WinDefend"
        assert out["user"] != "j.chen" and vault.unmask_text(out["user"]) == "j.chen"
    finally:
        m.end_vault()


def test_untraceable_commands_stay_opaque():
    import copilot_masking as m
    for spl in ("index=wp | join host [search index=x]", "index=wp | append [search index=x]",
                "index=wp | appendcols [search index=x]", "index=wp | union [search index=x]",
                "| multisearch [search index=a] [search index=b]", "index=wp | transpose",
                "index=wp | untable _time f v", "index=wp | xyseries a b c", "index=wp | foreach * [eval x=1]",
                "index=wp | map search=\"search x\"", "| loadjob savedsearch=a:b:c", "| savedsearch s",
                "| inputlookup people.csv", "`my_macro` | table user", "index=wp | `my_macro`"):
        assert m.spl_provenance(spl)[1], spl


def test_a_service_name_under_transaction_does_not_poison_the_vault():
    # rev-preview: strict masking after transaction tokenised WinDefend as a
    # user; the vault then masked it in every later result, even a plain
    # `stats count by ServiceName`.
    import copilot_masking as m
    m.begin_vault("cloud")
    try:
        first = m.mask_spl_rows("index=wp | transaction host",
                                [{"ServiceName": "WinDefend", "host": "WS-FIN-07", "duration": "4"}], "cloud")
        later = m.mask_spl_rows("index=wp | stats count by ServiceName",
                                [{"ServiceName": "WinDefend", "count": "3"}], "cloud")
        assert first[0]["ServiceName"] == "WinDefend" and later == [{"ServiceName": "WinDefend", "count": "3"}]
    finally:
        m.end_vault()



def test_known_output_commands_do_not_clear_opacity():
    import copilot_masking as m
    for tail in ("transaction host", "addtotals", "rangemap field=count low=0-5", "iplocation src_ip", "addinfo",
                 "convert ctime(_time) AS t", 'strcat a "-" b c', "spath", "nomv users", "fieldformat x=1",
                 "lookup ids uid OUTPUT owner", "table user", "stats count by user"):
        assert m.spl_provenance("| inputlookup people.csv | " + tail)[1], tail
    assert m.spl_provenance("index=x | lookup ids uid OUTPUT *")[1]


def test_lookup_output_names_are_whole_quoted_names():
    import copilot_masking as m
    defs, opaque = m.spl_provenance('index=x | lookup ids uid OUTPUT "full name" AS "Display Label", dept, '
                                    'mail AS "Work Mail" | convert auto(user) AS "Who Is"')
    assert {k: defs[k] for k in ("Display Label", "dept", "Work Mail")} == dict.fromkeys(
        ("Display Label", "dept", "Work Mail"), frozenset({"?"})) and not opaque
    assert defs["Who Is"] == {"user"}



def test_known_outputs_and_fieldformat_keep_earlier_provenance():
    import copilot_masking as m
    defs, _ = m.spl_provenance("index=wp | eval City=user, Total=src_user, range=user | iplocation src_ip "
                               "| addtotals | rangemap field=count low=0-5 | fieldformat bytes=tostring(user)")
    assert defs["City"] == {"user"} and defs["Total"] == {"src_user"} and defs["range"] == {"user"}
    assert defs["bytes"] == {"bytes", "user"} and defs["Country"] == frozenset()
    m.begin_vault("cloud")
    try:
        out = m.mask_spl_rows("index=wp | eval City=user | iplocation src_ip", [{"City": "j.chen"}], "cloud")[0]
        assert out["City"] != "j.chen"
    finally:
        m.end_vault()
