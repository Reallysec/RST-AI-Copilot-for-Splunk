# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""2.0.17-rc4: agentic search windows anchored on the alert time, not now."""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest
from ee_stub import set_entitled  # noqa: E402

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(_ROOT, "bin"), os.path.join(_ROOT, "bin", "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import copilot_time_anchor as ta  # noqa: E402
from copilot_toolguard import splunk_time_modifiers  # noqa: E402
import test_agentic_budget as _budget  # noqa: E402

tools_mod = _budget.tools_mod  # splunklib-stubbed import of bin/tools.py

T = datetime(2026, 10, 3, 15, 1, 59, tzinfo=timezone(timedelta(hours=8)))


def test_parse_time_forms():
    assert ta.parse_time("2026-10-03T15:01:59.000+08:00") == T
    assert ta.parse_time("2026-10-03T07:01:59Z") == T
    assert ta.parse_time(T.timestamp()) == T
    assert ta.parse_time(str(int(T.timestamp()))) == T
    assert ta.parse_time(int(T.timestamp() * 1000)) == T          # epoch ms
    assert ta.parse_time("2026-10-03 15:01:59") == datetime(2026, 10, 3, 15, 1, 59)  # naive stays naive
    for junk in (None, True, "yesterday", "", 42, "12:00"):
        assert ta.parse_time(junk) is None


def test_find_anchor_from_alert_fields():
    assert ta.find_anchor(json.dumps({"_time": "2026-10-03T15:01:59+08:00", "time": "x"})) == T
    assert ta.find_anchor(json.dumps({"rule": "r", "trigger_time": str(int(T.timestamp()))})) == T
    assert ta.find_anchor(json.dumps({"raw": {"_time": "2026-10-03T07:01:59Z"}})) == T
    assert ta.find_anchor("plain text alert, no JSON") is None
    assert ta.find_anchor(json.dumps({"user": "j.chen"})) is None


def test_find_anchor_falls_back_to_latest_context_event():
    ctx = json.dumps([{"_time": "2026-10-03T06:00:00Z"}, {"_time": "2026-10-03T07:01:59Z"}, {"x": 1}])
    assert ta.find_anchor(json.dumps({"user": "a"}), ctx) == T
    assert ta.find_anchor(json.dumps({"_time": "2026-10-01T00:00:00Z"}), ctx).day == 1  # alert wins
    assert ta.find_anchor("{}", "not json") is None


def test_prompt_note_window_is_absolute_and_runs_in_splunk():
    import re
    note = ta.prompt_note(T)
    assert "2026-10-03T15:01:59+08:00" in note and "earliest=-24h" in note  # named as what NOT to do
    # The window is given in a form Splunk runs as written (epoch), the ISO only
    # as a reading aid, never as a bound's value: a model shown ISO writes ISO.
    window = f"earliest={int((T - ta.BEFORE).timestamp())} latest={int((T + ta.AFTER).timestamp())}"
    assert window in note and "2026-10-02T15:01:59+08:00" in note
    assert not re.search(r"(?:earliest|latest)=\"?\d{4}-", note)
    assert splunk_time_modifiers(f"search index=fw {window}") == f"search index=fw {window}"


def test_prompt_note_states_the_alert_time_as_a_bound_value():
    """rc13: shown only the -24h/+2h window, the model took latest (alert + 2h)
    for the alert time and searched forward from it."""
    note = ta.prompt_note(T)
    at = ta.bound(T)
    assert f"写成 earliest/latest 的值就是 {at}" in note
    assert "告警前 24 小时到告警后 2 小时；latest 是窗口终点、不是告警时间" in note and "时区未知" not in note
    assert f"只查告警之后的事件写 earliest={at} latest={ta.bound(T + ta.AFTER)}" in note
    why = ta.now_relative_refusal("search index=a earliest=-24h", ta.iso(T))
    assert "24 h before to 2 h after the alert;" in why
    # Naive: the after-alert window keeps the slack too, or another zone misses the alert.
    naive = ta.parse_time("2026-10-01 03:00:00")
    note = ta.prompt_note(naive)
    assert "值就是 10/01/2026:03:00:00" in note
    assert "告警前 24 小时到告警后 2 小时，告警时区未知，两头各多留 14 小时" in note
    assert "只查告警之后的事件写 earliest=09/30/2026:13:00:00 latest=10/01/2026:19:00:00" in note
    why = ta.now_relative_refusal("search index=a earliest=-24h", ta.iso(naive))
    assert "24 h before to 2 h after the alert, plus 14 h on each side because the alert's time zone is unknown" in why


def _investigate(monkeypatch, alert, tools):
    """Drive CopilotInvestigateHandler.handleCreate with the LLM stubbed; returns
    (system prompt sent, anchor env seen during the call)."""
    import types

    import copilot_investigate_handler as IH
    seen = {}
    h = object.__new__(IH.CopilotInvestigateHandler)
    h.callerArgs = types.SimpleNamespace(data={"alert": [alert]})
    h.userName = "a"
    for name in ("_require_capability", "_enforce_rate_limit"):
        monkeypatch.setattr(IH.CopilotInvestigateHandler, name, lambda self, *a: None, raising=False)
    monkeypatch.setattr(IH.CopilotInvestigateHandler, "getSessionKey", lambda self: "sk", raising=False)
    monkeypatch.setattr(IH, "INVESTIGATE_SYSTEM_PROMPT", "SYS")
    monkeypatch.setattr(IH, "build_investigate_prompt", lambda a, c, s: a)
    set_entitled(monkeypatch, lambda sk, f: True)
    monkeypatch.setattr(IH, "load_llm_config", lambda sk: {})
    monkeypatch.setattr(IH, "get_masking_mode", lambda sk: "airgapped")
    monkeypatch.setattr(IH.copilot_bootstrap, "agentic_available", lambda: tools)
    monkeypatch.setattr(IH, "agentic_tools_enabled", lambda f: True)
    monkeypatch.setattr(IH, "KVStore", lambda sk: None)
    monkeypatch.setattr(IH.copilot_enrich, "asset_context_block", lambda *a: None)
    monkeypatch.setattr(IH.copilot_analysis, "record", lambda *a, **k: None)
    monkeypatch.setattr(IH, "audit_record", lambda *a, **k: None)

    def chat(sk, system, user, cfg, **kw):
        seen["system"], seen["env"] = system, kw.get("anchor")
        return {"summary": "s"}, "agentic" if tools else "requests", None

    monkeypatch.setattr(IH.copilot_router, "chat_json", chat)

    class Res:
        def append(self, k, v):
            pass

    h.handleCreate({"result": Res()})
    return seen


def test_handler_anchors_agent_on_alert_time_and_cleans_env(monkeypatch):
    pytest.importorskip("ee.agentic_investigation")  # the agentic run is Enterprise
    monkeypatch.delenv(ta.ENV, raising=False)
    seen = _investigate(monkeypatch, json.dumps({"_time": "2026-10-03T15:01:59+08:00", "src": "1.2.3.4"}), True)
    assert "时间锚点：告警时间是 2026-10-03T15:01:59+08:00" in seen["system"]
    assert seen["env"] == "2026-10-03T15:01:59+08:00"  # handed to the agent, which sets the tool env
    assert ta.ENV not in os.environ  # the handler itself never touches os.environ

    seen = _investigate(monkeypatch, json.dumps({"src": "1.2.3.4"}), True)   # no time known: now-relative
    assert "时间锚点" not in seen["system"] and seen["env"] is None
    seen = _investigate(monkeypatch, json.dumps({"_time": "2026-10-03T15:01:59+08:00"}), False)  # no tools
    assert "时间锚点" not in seen["system"] and seen["env"] is None


# ------------------------------------------------------- review fixes (rev-trace)
def test_out_of_range_years_give_no_anchor_and_handler_survives(monkeypatch):
    for v in ("0001-01-01T00:00:00", "9999-12-31T23:30:00", "2026-02-30T00:00:00"):
        assert ta.parse_time(v) is None, v
        seen = _investigate(monkeypatch, json.dumps({"_time": v}), True)  # used to raise OverflowError
        assert "时间锚点" not in seen["system"]


def test_iso_forms_python39_fromisoformat_rejects():
    assert ta.parse_time("2026-10-03T15:01:59+0800") == T                       # offset without colon
    assert ta.parse_time("2026-10-03T15:01:59.5+08:00") == T.replace(microsecond=500000)
    assert ta.parse_time("2026-10-03T07:01:59.1234567Z") == T.replace(microsecond=123456)
    assert ta.parse_time("2026-10-03T15:01:59+08") == T


def test_es_notable_prefers_activity_time_over_creation_time():
    notable = {"_time": "2026-10-05T00:00:00Z", "orig_time": str(int(T.timestamp()))}
    assert ta.find_anchor(json.dumps(notable)) == T
    assert ta.find_anchor(json.dumps({"_time": "2026-10-05T00:00:00Z", "firstTime": "2026-10-03T07:01:59Z"})) == T


def test_window_overflow_falls_back_to_no_anchor(monkeypatch):
    # Even if a value past the year bound got through, the anchor is dropped
    # instead of OverflowError surfacing in prompt_note.
    monkeypatch.setattr(ta, "_find", lambda a, c: datetime(9999, 12, 31, 23, 30))
    assert ta.find_anchor("{}") is None
    monkeypatch.setattr(ta, "_find", lambda a, c: datetime(1, 1, 1))
    assert ta.find_anchor("{}") is None


def test_four_digit_fraction():
    assert ta.parse_time("2026-10-03T15:01:59.1234+08:00") == T.replace(microsecond=123400)


# ------------------------------------------- rc6 final: zone names, guard
RC6_ALERT_TIME = "2026-10-12 09:09:37.000 GMT"   # as Splunk rendered _time in the rc6 run
RC6_STEP1 = ('search index=* host="WS-FIN-07" user="j.chen" earliest="-2h@h" latest="+2h@h" '
             '| where _time>=relative_time(now(),"-2h") AND _time<=relative_time(now(),"+2h") | head 50')


def test_splunk_zone_name_times_anchor():
    utc = datetime(2026, 10, 12, 9, 9, 37, tzinfo=timezone.utc)
    assert ta.parse_time(RC6_ALERT_TIME) == utc
    assert ta.parse_time("2026-10-12 09:09:37 UTC") == utc
    assert ta.parse_time("2026-10-12 17:09:37.000 CST") == datetime(2026, 10, 12, 17, 9, 37)  # ambiguous: naive
    assert ta.parse_time("2026-10-12 09:09:37 NOTAZONE") is None
    assert ta.find_anchor(json.dumps({"_time": RC6_ALERT_TIME, "dest": "WS-FIN-07"})) == utc


def test_now_relative_window_is_refused_when_the_alert_time_is_known():
    a = ta.iso(ta.parse_time(RC6_ALERT_TIME))
    why = ta.now_relative_refusal(RC6_STEP1, a)
    assert why.startswith("refused:") and "earliest=1791709777 latest=1791803377" in why
    assert "(2026-10-11T09:09:37+00:00 to 2026-10-12T11:09:37+00:00:" in why
    assert "(as a bound value: 1791796177)" in why and "not the alert time" in why
    assert ta.now_relative_refusal('search index=fw earliest=-24h', a)
    assert ta.now_relative_refusal('search index=fw earliest=1791796177 | where _time > relative_time(now(), "-1h")', a)
    # Allowed: absolute window (incl. latest=now), all-time, or no anchor known.
    assert ta.now_relative_refusal('search index=fw earliest=10/12/2026:09:00:00 latest=10/12/2026:11:00:00', a) == ""
    assert ta.now_relative_refusal('search index=fw earliest=1791796177 latest=now', a) == ""
    assert ta.now_relative_refusal('search index=fw src=1.2.3.4', a) == ""
    assert ta.now_relative_refusal(RC6_STEP1, "") == ""
    assert ta.now_relative_refusal(RC6_STEP1, "garbage") == ""          # fail open on a bad anchor


def test_run_spl_refuses_now_relative_window_with_anchor(tools_mod, monkeypatch):
    monkeypatch.setattr(tools_mod, "_TOOL_MAX", 0)
    ran, traced = [], []
    monkeypatch.setattr(tools_mod, "_rows", lambda ctx, q, n: ran.append(q) or [{"a": 1}])
    monkeypatch.setattr(tools_mod, "_trace", lambda tool, ok, **x: traced.append((tool, ok, x)))

    class Ctx:
        service = None

    monkeypatch.setenv(ta.ENV, ta.iso(ta.parse_time(RC6_ALERT_TIME)))
    out = json.loads(tools_mod.run_spl(Ctx(), RC6_STEP1))
    assert out["error"].startswith("refused:") and not ran
    assert traced[-1][2]["error"] == "now_relative_window" and traced[-1][2]["refused"] is True
    out = json.loads(tools_mod.run_spl(Ctx(), 'index=* host="WS-FIN-07" earliest="10/12/2026:09:09:37" latest="10/12/2026:10:30:00"'))
    assert out["ok"] and len(ran) == 1
    monkeypatch.delenv(ta.ENV)
    assert json.loads(tools_mod.run_spl(Ctx(), RC6_STEP1))["ok"]               # no anchor: unchanged behaviour


# ------------------------------- every _time form Splunk emits (real samples)
# ent / wp run (rc6 final): rendered _time with a zone name.
ENT_ALERT = {"signature": "WP - Suspicious PowerShell Download", "dest": "WS-FIN-07", "user": "j.chen",
             "_time": "2026-10-12 09:09:37.000 GMT"}
# esv ES notable: notable
# creation in _time, the activity in orig_time / time as epoch strings.
ESV_NOTABLE = {"_time": "2026-10-05T12:52:28.000+00:00", "orig_time": "1791204748.0", "time": "1791204748",
               "info_min_time": "0.000", "info_max_time": "+Infinity"}


def test_every_splunk_time_form_anchors():
    z = timezone.utc
    assert ta.find_anchor(json.dumps(ENT_ALERT)) == datetime(2026, 10, 12, 9, 9, 37, tzinfo=z)
    assert ta.find_anchor(json.dumps(ESV_NOTABLE)) == datetime(2026, 10, 5, 12, 52, 28, tzinfo=z)
    cases = {
        "2026-10-05T12:52:28.000+00:00": datetime(2026, 10, 5, 12, 52, 28, tzinfo=z),   # REST / JSON
        "2026-10-05 12:52:28.000 GMT": datetime(2026, 10, 5, 12, 52, 28, tzinfo=z),     # rendered, ms + zone
        "2026-10-05 12:52:28 UTC": datetime(2026, 10, 5, 12, 52, 28, tzinfo=z),
        "1791204748.0": datetime(2026, 10, 5, 12, 52, 28, tzinfo=z),                     # epoch string
        "1791204748000": datetime(2026, 10, 5, 12, 52, 28, tzinfo=z),                    # epoch ms
        "10/05/2026 12:52:28": datetime(2026, 10, 5, 12, 52, 28),                         # convert ctime()
        "10/05/2026 12:52:28.123": datetime(2026, 10, 5, 12, 52, 28, 123000),
        "10/05/2026:12:52:28": datetime(2026, 10, 5, 12, 52, 28),                         # time-modifier form
        "10/05/2026 12:52:28 GMT": datetime(2026, 10, 5, 12, 52, 28, tzinfo=z),
    }
    for raw, want in cases.items():
        assert ta.parse_time(raw) == want, raw
    for junk in ("0.000", "+Infinity", "13/13/2026 12:52:28", "2026-10-05 12:52:28 NOTAZONE"):
        assert ta.parse_time(junk) is None, junk


def test_es_correlation_fields_first_and_last_time():
    assert ta.find_anchor(json.dumps({"_time": "2026-10-06T00:00:00Z", "firstTime": "10/05/2026 12:52:28"})) \
        == datetime(2026, 10, 5, 12, 52, 28)
    assert ta.find_anchor(json.dumps({"_time": "2026-10-06T00:00:00Z", "lastTime": "1791204748"})) \
        == datetime(2026, 10, 5, 12, 52, 28, tzinfo=timezone.utc)


def _window_from(refusal):
    import re
    return re.search(r"earliest=\S+ latest=\S+", refusal).group(0)


def test_suggested_window_passes_the_guard_round_trip():
    """The refusal is model-facing English; the window it suggests must be one
    the guard accepts once run_spl's ISO rewrite has run (aware and naive)."""
    for raw in (ENT_ALERT["_time"], "10/05/2026 12:52:28", ESV_NOTABLE["orig_time"]):
        a = ta.iso(ta.parse_time(raw))
        why = ta.now_relative_refusal("search index=main earliest=-24h", a)
        assert why.isascii() and why.startswith("refused:")
        spl = splunk_time_modifiers(f"search index=main {_window_from(why)}")
        assert "T" not in spl.split("earliest=")[1][:20]          # rewritten to a Splunk form
        assert ta.now_relative_refusal(spl, a) == "", (raw, spl)


def test_run_spl_runs_the_window_it_suggested(tools_mod, monkeypatch):
    monkeypatch.setattr(tools_mod, "_TOOL_MAX", 0)
    ran = []
    monkeypatch.setattr(tools_mod, "_rows", lambda ctx, q, n: ran.append(q) or [{"a": 1}])

    class Ctx:
        service = None

    monkeypatch.setenv(ta.ENV, ta.iso(ta.parse_time(ENT_ALERT["_time"])))
    why = json.loads(tools_mod.run_spl(Ctx(), 'index=* host="WS-FIN-07" earliest=-2h@h'))["error"]
    out = json.loads(tools_mod.run_spl(Ctx(), f'index=* host="WS-FIN-07" {_window_from(why)}'))
    assert out["ok"] and len(ran) == 1


def _explain(monkeypatch, event, tools=True):
    import types

    import copilot_explain_handler as EH
    seen = {}
    h = object.__new__(EH.CopilotExplainHandler)
    h.callerArgs = types.SimpleNamespace(data={"event": [event]})
    h.userName = "a"
    monkeypatch.setattr(EH.CopilotExplainHandler, "_enforce_rate_limit", lambda self, *a: None, raising=False)
    monkeypatch.setattr(EH.CopilotExplainHandler, "getSessionKey", lambda self: "sk", raising=False)
    monkeypatch.setattr(EH, "load_llm_config", lambda sk: {})
    monkeypatch.setattr(EH, "get_masking_mode", lambda sk: "airgapped")
    monkeypatch.setattr(EH.copilot_bootstrap, "agentic_available", lambda: tools)
    monkeypatch.setattr(EH, "agentic_tools_enabled", lambda f: True)
    monkeypatch.setattr(EH, "KVStore", lambda sk: None)
    monkeypatch.setattr(EH.copilot_analysis, "record", lambda *a, **k: None)
    monkeypatch.setattr(EH, "audit_record", lambda *a, **k: None)

    def chat(sk, system, user, cfg, **kw):
        seen["system"], seen["anchor"] = system, kw.get("anchor")
        return {"summary": "s"}, "agentic", None

    monkeypatch.setattr(EH.copilot_router, "chat_json", chat)

    class Res:
        def append(self, k, v):
            pass

    h.handleCreate({"result": Res()})
    return seen


def test_explain_event_is_anchored_too(monkeypatch):
    seen = _explain(monkeypatch, json.dumps(ENT_ALERT))
    assert seen["anchor"] == "2026-10-12T09:09:37+00:00" and "时间锚点" in seen["system"]
    seen = _explain(monkeypatch, "Oct 12 09:09:37 host sshd: Failed password")   # plain text: no anchor
    assert seen["anchor"] is None and "时间锚点" not in seen["system"]
    seen = _explain(monkeypatch, json.dumps(ENT_ALERT), tools=False)
    assert seen["anchor"] is None


# ------------------------------------------- review round 2 (rev-trace @91c066b)
A_UTC = "2026-10-12T09:09:37+00:00"


def test_any_relative_bound_refuses_even_next_to_an_absolute_one():
    outer_rel = 'index=a earliest=-2h@h [search index=b earliest=1791612000 | fields user]'
    inner_rel = 'index=a earliest=1791612000 [search index=b earliest=-2h@h | fields user]'
    assert ta.now_relative_refusal(outer_rel, A_UTC)
    assert ta.now_relative_refusal(inner_rel, A_UTC)
    assert ta.now_relative_refusal('index=a earliest=1791612000 latest="+2h@h"', A_UTC)   # rc6 latest
    assert ta.now_relative_refusal('index=a earliest=1791612000 latest=now', A_UTC) == ""


def test_other_now_relative_forms_refuse():
    for spl in ('index=a earliest=1791612000 | where _time > now()-7200',
                'index=a earliest=1791612000 | eval cut=now()-86400 | where _time>cut',
                'index=a earliest=1791612000 | where _time > time()-60',
                'index=a _index_earliest=-24h',
                'index=a earliest=1791612000 _index_latest=-1h',
                'index=a startdaysago=3', 'index=a starthoursago=6', 'index=a startminutesago=30',
                'index=a endhoursago=1', 'index=a daysago=2'):
        assert ta.now_relative_refusal(spl, A_UTC), spl
    # Not a now() call: strptime / a field named *_time.
    assert ta.now_relative_refusal('index=a earliest=1791612000 | eval t=strptime(x,"%s")', A_UTC) == ""


def test_relative_tokens_inside_string_literals_are_ignored():
    for spl in ('index=a earliest=1791612000 | eval note="earliest=-24h"',
                'index=a earliest=1791612000 | eval msg="call now() later"',
                'index=a earliest=1791612000 "startdaysago=3"'):
        assert ta.now_relative_refusal(spl, A_UTC) == "", spl
    assert ta.now_relative_refusal('index=a earliest="-2h@h"', A_UTC)   # a quoted VALUE is still a bound


def test_zone_names_with_one_offset_map_to_it():
    for raw, hours in (("2026-10-12 09:09:37 EST", -5), ("2026-10-12 09:09:37 EDT", -4),
                       ("2026-10-12 09:09:37 PDT", -7), ("2026-10-12 09:09:37.000 JST", 9),
                       ("2026-10-12 09:09:37 CEST", 2), ("2026-10-12 09:09:37 AEDT", 11),
                       ("10/12/2026 09:09:37 SGT", 8)):
        t = ta.parse_time(raw)
        assert t.utcoffset() == timedelta(hours=hours), raw
    for raw in ("2026-10-12 09:09:37 CST", "2026-10-12 09:09:37 IST", "2026-10-12 09:09:37 BST",
                "2026-10-12 09:09:37 AST", "2026-10-12 09:09:37 FOO"):
        assert ta.parse_time(raw).tzinfo is None, raw                  # ambiguous / unknown: naive


def test_naive_anchor_window_covers_any_offset():
    t = ta.parse_time("2026-10-12 09:09:37 CST")          # US Central = 15:09:37Z; China = 01:09:37Z
    start, end = ta.window(t)
    assert (start, end) == (t - timedelta(hours=38), t + timedelta(hours=16))
    aware = ta.parse_time("2026-10-12 09:09:37 GMT")
    assert ta.window(aware) == (aware - timedelta(hours=24), aware + timedelta(hours=2))
    # The refusal and the prompt note both carry the widened window, and it round-trips.
    why = ta.now_relative_refusal("search index=main earliest=-24h", ta.iso(t))
    window = "earliest=10/10/2026:19:09:37 latest=10/13/2026:01:09:37"   # naive: the user's zone
    assert window == f"earliest={ta.bound(start)} latest={ta.bound(end)}"
    assert window in why and window in ta.prompt_note(t)
    spl = splunk_time_modifiers(f"search index=main {_window_from(why)}")
    assert ta.now_relative_refusal(spl, ta.iso(t)) == ""


def test_month_day_order():
    assert ta.parse_time("12/10/2026 09:09:37") == datetime(2026, 12, 10, 9, 9, 37)   # Splunk m/d/Y
    assert ta.parse_time("13/05/2026 12:52:28") == datetime(2026, 5, 13, 12, 52, 28)  # only d/m/Y fits
    assert ta.parse_time("13/13/2026 12:52:28") is None
