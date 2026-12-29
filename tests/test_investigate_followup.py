# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""op=followup on copilot_investigate (2.0.18): an analyst's question on an
earlier conclusion, by archived record (analysis_id) or posted-back JSON.

The question is the task, the earlier conclusion background; both are masked
in the same vault as the alert, so a value keeps one placeholder across all
three. Every investigation now returns its archive id (analysis_id), and a
follow-up's record names its parent.
"""
from __future__ import annotations

import json
import os
import sys
import types
from datetime import datetime, timezone

import pytest
import ee_loader  # noqa: E402
from ee_stub import set_entitled  # noqa: E402

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(_ROOT, "bin"), os.path.join(_ROOT, "bin", "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import splunk.admin as admin  # noqa: E402

import alert_investigation_core as core  # noqa: E402
import copilot_investigate_handler as IH  # noqa: E402
import copilot_time_anchor as ta  # noqa: E402

ALERT = json.dumps({"src_ip": "203.0.113.10", "user": "j.chen", "_time": "2026-10-28T10:00:00Z",
                    "signature": "后台登录使用已泄露密码"})
PRIOR = {
    "summary": "203.0.113.10 用 j.chen 登录后台",
    "alert_type": "账号泄漏", "severity": "high", "confidence": "medium",
    "is_likely_false_positive": False, "false_positive_reason": "",
    "timeline": [{"time": "2026-10-28T10:00:00Z", "event": "j.chen 从 203.0.113.10 登录"}],
    "attack_chain": [], "mitre_techniques": [],
    "affected_assets": [{"type": "user", "id": "j.chen"}, {"type": "ip", "id": "203.0.113.10"}],
    "recommended_actions": ["重置 j.chen 的密码"],
    "tool_trace": [{"tool": "run_spl", "args": "index=auth"}],
    "evidence_check": {"version": 1, "checked": 2, "unverified": 1,
                       "items": [{"section": "affected_assets", "index": 2, "values": ["198.51.100.7"]}]},
    "mask_hints": [["j***n", "j.chen"]],
}
QUESTION = "再查一下 203.0.113.10 最近 7 天还连过哪些主机，j.chen 呢"


class Res:
    def __init__(self):
        self.data = {}

    def append(self, k, v):
        self.data[k] = v


@pytest.fixture
def env(monkeypatch):
    """A handler wired to fakes; ``env`` records what reached the model and the archive."""
    seen = {"records": [], "audit": [], "store": {}}
    h = object.__new__(IH.CopilotInvestigateHandler)
    h.userName = "svc_signaldesk"
    for name in ("_require_capability", "_enforce_rate_limit"):
        monkeypatch.setattr(IH.CopilotInvestigateHandler, name, lambda self, *a: None, raising=False)
    monkeypatch.setattr(IH.CopilotInvestigateHandler, "getSessionKey", lambda self: "sk", raising=False)

    def followup_prompt(alert, prior, question, context=None, sourcetype=None):
        seen["prompt_args"] = {"alert": alert, "prior": prior, "question": question, "context": context}
        return f"F|{alert}|{prior}|{question}|{context}"
    monkeypatch.setattr(IH, "INVESTIGATE_SYSTEM_PROMPT", "SYS")
    monkeypatch.setattr(IH, "FOLLOWUP_SYSTEM_NOTE", "|FOLLOWUP")
    monkeypatch.setattr(IH, "build_investigate_prompt", lambda a, c, s: f"I|{a}|{c}")
    monkeypatch.setattr(IH, "build_followup_prompt", followup_prompt)
    set_entitled(monkeypatch, lambda sk, f: True)
    monkeypatch.setattr(IH, "load_llm_config", lambda sk: {})
    monkeypatch.setattr(IH, "get_masking_mode", lambda sk: "cloud")
    monkeypatch.setattr(IH.copilot_bootstrap, "agentic_available", lambda: False)
    monkeypatch.setattr(IH, "KVStore", lambda sk: None)
    monkeypatch.setattr(IH.copilot_enrich, "asset_context_block", lambda *a: None)
    monkeypatch.setattr(IH.copilot_splcheck, "mark_actions", lambda *a: None)
    monkeypatch.setattr(IH, "audit_record", lambda *a, **k: seen["audit"].append((a, k)))

    def record(kv, kind, doc, **kw):
        seen["records"].append((kind, json.loads(json.dumps(doc)), kw))
        return "rec-new"
    monkeypatch.setattr(IH.copilot_analysis, "record", record)
    monkeypatch.setattr(IH.copilot_analysis, "get_record",
                        lambda kv, rec_id, owner=None: seen["store"].get(rec_id))

    def chat(sk, system, user, cfg, **kw):
        seen["system"], seen["user"], seen["kw"] = system, user, kw
        return seen.get("answer", {"summary": "ok"}), "requests", None
    monkeypatch.setattr(IH.copilot_router, "chat_json", chat)

    def run(**args):
        h.callerArgs = types.SimpleNamespace(data={k: [v] for k, v in args.items()})
        res = Res()
        h.handleCreate({"result": res})
        return res.data
    seen["run"] = run
    return seen


def _stored(rec_id="rec-1", payload=None, source_alert=ALERT, kind="investigation"):
    return {"id": rec_id, "kind": kind, "payload": payload if payload is not None else PRIOR,
            "source_alert": source_alert, "parent_id": None}


def test_followup_by_analysis_id_masks_alert_prior_and_question_in_one_vault(env):
    env["store"]["rec-1"] = _stored()
    out = env["run"](op="followup", analysis_id="rec-1", question=QUESTION)
    args = env["prompt_args"]
    for real in ("203.0.113.10", "j.chen"):
        assert real not in env["user"], real
    # The alert tokenised them first; the conclusion and the question reuse those placeholders.
    assert "203.0.113.x#1" in args["alert"] and "203.0.113.x#1" in args["prior"] and "203.0.113.x#1" in args["question"]
    assert "j***n#1" in args["alert"] and "j***n#1" in args["prior"] and "j***n#1" in args["question"]
    # Bookkeeping stays out of the background the model sees.
    prior = json.loads(args["prior"])
    assert "tool_trace" not in prior and "evidence_check" not in prior and "mask_hints" not in prior
    assert env["system"].startswith("SYS") and "|FOLLOWUP" in env["system"]
    assert env["kw"]["anchor"] is None  # a follow-up's searches are not pinned to the alert time
    analysis = json.loads(out["analysis"])
    assert analysis["parent_id"] == "rec-1" and analysis["followup_question"] == QUESTION
    assert out["analysis_id"] == "rec-new"
    ((kind, doc, kw),) = env["records"]
    assert kind == "investigation" and kw["parent_id"] == "rec-1" and kw["source_alert"] == ALERT
    (_a, audit), = env["audit"]
    assert audit["followup"] is True and audit["parent_id"] == "rec-1" and audit["analysis_id"] == "rec-new"


def test_followup_restores_real_values_in_the_answer(env):
    env["store"]["rec-1"] = _stored()
    env["answer"] = {"summary": "203.0.113.x#1 还连过 pay-adm-01", "affected_assets": [{"type": "ip", "id": "203.0.113.x#1"}]}
    analysis = json.loads(env["run"](op="followup", analysis_id="rec-1", question=QUESTION)["analysis"])
    assert analysis["summary"] == "203.0.113.10 还连过 pay-adm-01"
    assert analysis["affected_assets"] == [{"type": "ip", "id": "203.0.113.10"}]


def test_followup_by_posted_investigation_without_alert(env):
    out = env["run"](op="followup", investigation=json.dumps(PRIOR), question=QUESTION)
    args = env["prompt_args"]
    assert args["alert"] is None
    # No alert to tokenise first: the hints and asset ids register the real values.
    assert "j.chen" not in env["user"] and "203.0.113.10" not in env["user"]
    assert "j***n#1" in args["prior"] and "j***n#1" in args["question"]
    assert json.loads(out["analysis"])["parent_id"] is None
    assert env["records"][0][2]["parent_id"] is None


def test_followup_caller_alert_overrides_the_archived_one(env):
    env["store"]["rec-1"] = _stored(source_alert=None)
    env["run"](op="followup", analysis_id="rec-1", question=QUESTION, alert=ALERT)
    assert "203.0.113.x#1" in env["prompt_args"]["alert"]
    assert env["records"][0][2]["source_alert"] == ALERT  # the chain keeps an alert for the next follow-up


@pytest.mark.parametrize("args,msg", [
    ({"analysis_id": "rec-1"}, "question is required"),
    ({"analysis_id": "rec-1", "question": "x" * (IH.MAX_QUESTION_LEN + 1)}, "question exceeds"),
    ({"question": "q"}, "analysis_id or investigation is required"),
    ({"analysis_id": "nope", "question": "q"}, "is not an investigation"),
    ({"analysis_id": "tri-1", "question": "q"}, "is not an investigation"),
    ({"investigation": "{bad", "question": "q"}, "investigation must be JSON"),
    ({"investigation": "[1]", "question": "q"}, "must be a JSON object"),
])
def test_followup_rejects_bad_input_before_any_llm_call(env, args, msg):
    env["store"]["rec-1"] = _stored()
    env["store"]["tri-1"] = _stored("tri-1", kind="triage")
    with pytest.raises(admin.ArgValidationException, match=msg):
        env["run"](op="followup", **args)
    assert "user" not in env and not env["records"]


def test_plain_investigation_returns_analysis_id_and_archives_its_alert(env):
    out = env["run"](alert=ALERT)
    assert out["analysis_id"] == "rec-new"
    assert env["user"].startswith("I|")
    ((_k, doc, kw),) = env["records"]
    assert kw["source_alert"] == ALERT and kw["parent_id"] is None
    assert "parent_id" not in doc and "followup_question" not in doc


def test_analysis_id_is_empty_when_the_archive_write_fails(env, monkeypatch):
    monkeypatch.setattr(IH.copilot_analysis, "record", lambda *a, **k: None)
    assert env["run"](alert=ALERT)["analysis_id"] == ""


def test_a_chat_result_row_is_not_archived_for_follow_ups(env):
    env["run"](alert=ALERT, from_result="1", result_spl="index=auth | table src_ip user")
    assert env["records"][0][2]["source_alert"] is None


def test_followup_on_the_agentic_engine_gets_the_followup_tools_and_time_note(env, monkeypatch):
    monkeypatch.setattr(IH.copilot_bootstrap, "agentic_available", lambda: True)
    monkeypatch.setattr(IH, "agentic_tools_enabled", lambda kind: True)
    env["store"]["rec-1"] = _stored()
    env["run"](op="followup", analysis_id="rec-1", question=QUESTION)
    ag = pytest.importorskip("ee.agentic_investigation")
    assert ag.FOLLOWUP_TOOL_ADDENDUM in env["system"] and ag.TOOL_ADDENDUM not in env["system"]
    assert "原告警时间是 2026-10-28T10:00:00+00:00" in env["system"] and "从现在往前算" in env["system"]
    assert env["kw"]["anchor"] is None


def test_without_enterprise_the_agentic_engine_degrades_to_one_pass(env, monkeypatch):
    """Open edition: agentic runtime present and enabled, but no
    agentic_investigation entitlement -> no tools, no error, same answer."""
    asked = []
    monkeypatch.setattr(IH.copilot_bootstrap, "agentic_available", lambda: True)
    monkeypatch.setattr(IH, "agentic_tools_enabled", lambda kind: True)
    set_entitled(monkeypatch, lambda sk, f: asked.append(f) or False)
    out = env["run"](alert=ALERT)
    assert asked == (["agentic_investigation"] if ee_loader.EE_INSTALLED else [])
    assert "run_spl(spl)" not in env["system"]
    assert env["kw"]["tools"] is False
    assert out["analysis_id"] == "rec-new"


def test_prior_evidence_keeps_findings_but_not_values_already_unverified():
    inv = dict(PRIOR, affected_assets=PRIOR["affected_assets"] + [{"type": "ip", "id": "198.51.100.7"}])
    text = IH.prior_evidence(inv)
    assert "203.0.113.10" in text and "j.chen" in text
    assert "198.51.100.7" not in text
    assert "index=auth" not in text  # the trace is bookkeeping, not a finding


def test_followup_note_counts_back_from_now_and_names_the_alert_time():
    now = datetime(2026, 11, 3, 8, 0, tzinfo=timezone.utc)
    alert_t = datetime(2026, 10, 28, 10, 0, tzinfo=timezone.utc)
    note = ta.followup_note(alert_t, now)
    assert "现在是 2026-11-03T08:00:00+00:00" in note
    assert f"earliest={int(datetime(2026, 10, 27, 8, 0, tzinfo=timezone.utc).timestamp())} latest={int(now.timestamp())}" in note
    assert "原告警时间是 2026-10-28T10:00:00+00:00" in note
    assert "原告警时间" not in ta.followup_note(None, now)


def test_followup_prompt_fences_alert_and_prior_as_data_and_the_question_as_the_task():
    p = core.build_followup_prompt('{"a": 1}', '{"summary": "s"}', "q?", "ctx-row", "auth")
    assert "UNTRUSTED-ALERT" in p and "PRIOR-CONCLUSION" in p and "ANALYST-QUESTION" in p and "UNTRUSTED-CONTEXT" in p
    assert p.index("PRIOR-CONCLUSION") < p.index("ANALYST-QUESTION")
    assert "不属于数据区" in p and "sourcetype: auth" in p
    bare = core.build_followup_prompt(None, "{}", "q?")
    assert "未提供原始告警" in bare and "UNTRUSTED-CONTEXT" not in bare
    assert "追问模式" in core.FOLLOWUP_SYSTEM_NOTE


def test_airgapped_followup_sends_the_conclusion_and_question_as_given(env, monkeypatch):
    monkeypatch.setattr(IH, "get_masking_mode", lambda sk: "airgapped")
    env["store"]["rec-1"] = _stored()
    env["run"](op="followup", analysis_id="rec-1", question=QUESTION)
    assert "j.chen" in env["prompt_args"]["prior"] and env["prompt_args"]["question"] == QUESTION
    assert "tool_trace" not in json.loads(env["prompt_args"]["prior"])


def test_archive_keeps_parent_and_source_alert_for_the_next_follow_up():
    import copilot_analysis

    class KV:
        def __init__(self):
            self.rows = {}

        def insert(self, coll, rec):
            self.rows[rec["_key"]] = dict(rec)

        def get(self, coll, key):
            return self.rows.get(key)

    kv = KV()
    first = copilot_analysis.record(kv, "investigation", PRIOR, owner="a", source_alert=ALERT)
    second = copilot_analysis.record(kv, "investigation", {"summary": "s2"}, owner="a", parent_id=first,
                                     source_alert=ALERT)
    assert "parent_id" not in kv.rows[first]
    rec = copilot_analysis.get_record(kv, second)
    assert rec["parent_id"] == first and rec["source_alert"] == ALERT and rec["payload"] == {"summary": "s2"}
    assert copilot_analysis.get_record(kv, first)["parent_id"] is None


# --- review fixes -----------------------------------------------------------
@pytest.mark.parametrize("hints", [None, {"a": 1}])
def test_masked_followup_refuses_a_conclusion_without_a_masking_record(env, hints):
    """An airgapped run (or a posted copy stripped of mask_hints) leaves no way
    to find the names in its free text: refused before anything reaches the LLM."""
    prior = {k: v for k, v in PRIOR.items() if k != "mask_hints"}
    prior["summary"] = "j.chen 与 m.zhang 均从 203.0.113.10 登录"
    if hints is not None:
        prior["mask_hints"] = hints
    env["store"]["rec-1"] = _stored(payload=prior)
    with pytest.raises(admin.ArgValidationException, match="no masking record"):
        env["run"](op="followup", analysis_id="rec-1", question=QUESTION)
    assert "user" not in env


def test_airgapped_followup_accepts_a_conclusion_without_hints(env, monkeypatch):
    monkeypatch.setattr(IH, "get_masking_mode", lambda sk: "airgapped")
    env["store"]["rec-1"] = _stored(payload={k: v for k, v in PRIOR.items() if k != "mask_hints"})
    env["run"](op="followup", analysis_id="rec-1", question=QUESTION)
    assert "j.chen" in env["prompt_args"]["prior"]


def test_hints_are_registered_before_the_alert_is_masked(env):
    alert = json.dumps({"src_ip": "203.0.113.10", "signature": "会话被 m.zhang 接管"})
    prior = dict(PRIOR, summary="m.zhang 的会话被接管", mask_hints=[["m***g", "m.zhang"]])
    env["store"]["rec-1"] = _stored(payload=prior, source_alert=alert)
    env["run"](op="followup", analysis_id="rec-1", question="m.zhang 还登录过哪里")
    args = env["prompt_args"]
    assert "m.zhang" not in env["user"]
    assert "m***g#1" in args["alert"] and "m***g#1" in args["prior"] and "m***g#1" in args["question"]


def test_a_chained_followup_hints_the_values_its_question_named(env):
    env["store"]["rec-1"] = _stored()
    env["answer"] = {"summary": "203.0.113.x#1 无更多连接"}
    analysis = json.loads(env["run"](op="followup", analysis_id="rec-1", question=QUESTION)["analysis"])
    assert ["j***n", "j.chen"] in [list(h) for h in analysis["mask_hints"]]  # named only in the question


def test_prior_evidence_removes_whole_values_only():
    inv = dict(PRIOR, summary="10.0.0.15 admin_backup 与 10.0.0.1 admin",
               evidence_check={"items": [{"section": "timeline", "index": 0, "values": ["10.0.0.1", "admin"]}]})
    text = IH.prior_evidence(inv)
    assert "10.0.0.15 admin_backup" in text and "10.0.0.1 " not in text and " admin\"" not in text


def test_an_oversized_archived_conclusion_is_refused(env):
    env["store"]["rec-1"] = _stored(payload=dict(PRIOR, summary="x" * IH.MAX_PRIOR_LEN))
    with pytest.raises(admin.ArgValidationException, match="exceeds"):
        env["run"](op="followup", analysis_id="rec-1", question=QUESTION)


def test_archive_read_endpoint_does_not_return_the_source_alert(monkeypatch):
    import copilot_analysis_handler as AH
    h = object.__new__(AH.CopilotAnalysisHandler)
    h.callerArgs = types.SimpleNamespace(data={"op": ["get"], "id": ["rec-1"]})
    monkeypatch.setattr(AH.CopilotAnalysisHandler, "getSessionKey", lambda self: "sk", raising=False)
    monkeypatch.setattr(AH, "KVStore", lambda sk: None)
    monkeypatch.setattr(AH.copilot_analysis, "get_record", lambda *a, **k: _stored())
    res = Res()
    h.handleCreate({"result": res})
    rec = json.loads(res.data["record"])
    assert "source_alert" not in rec and rec["payload"]["summary"] == PRIOR["summary"]


def test_an_answer_without_a_conclusion_is_asked_once_more(env, monkeypatch):
    # A real model answered a follow-up with a bare {"spl": ...}: the dialog showed an empty conclusion.
    env["store"]["rec-1"] = _stored()
    answers, users = [{"spl": "index=x"}, {"summary": "ok"}], []

    def chat(sk, system, user, cfg, **kw):
        users.append(user)
        return answers.pop(0), "requests", None
    monkeypatch.setattr(IH.copilot_router, "chat_json", chat)
    out = env["run"](op="followup", analysis_id="rec-1", question=QUESTION)
    assert json.loads(out["analysis"])["summary"] == "ok"
    assert users[1] == users[0] + core.NOT_A_CONCLUSION_NOTE

    answers[:] = [{"spl": "index=x"}, {"summary": " "}]
    with pytest.raises(Exception, match="did not return an investigation conclusion"):
        env["run"](op="followup", analysis_id="rec-1", question=QUESTION)
    assert len(env["records"]) == 1  # the failed one is not archived


def test_followup_without_tools_is_told_so(env, monkeypatch):
    env["store"]["rec-1"] = _stored()
    env["run"](op="followup", analysis_id="rec-1", question=QUESTION)
    assert core.FOLLOWUP_NO_TOOLS_NOTE in env["system"] and core.FOLLOWUP_TOOLS_NOTE not in env["system"]
    assert env["kw"]["max_tokens"] == 4096
    monkeypatch.setattr(IH, "load_llm_config", lambda sk: {"max_tokens": "8192"})
    env["run"](op="followup", analysis_id="rec-1", question=QUESTION)
    assert env["kw"]["max_tokens"] == 8192


def test_a_single_pass_is_not_flagged_degraded(env, monkeypatch):
    def chat(sk, system, user, cfg, **kw):
        kw["fallback_user"]([])  # the agent engine failed, the requests engine answered
        return {"summary": "ok"}, "requests", None
    monkeypatch.setattr(IH.copilot_router, "chat_json", chat)
    assert "degraded" not in json.loads(env["run"](alert=ALERT)["analysis"])
