# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""2.0.17 rc7: SPL handed to the analyst must run as written (ISO time bounds
match nothing in Splunk; a trailing pipe breaks once anything is appended)."""
from __future__ import annotations

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(_ROOT, "bin"), os.path.join(_ROOT, "bin", "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import copilot_providers  # noqa: E402
import copilot_router  # noqa: E402
from copilot_toolguard import tidy_result, tidy_spl, tidy_spl_in_text  # noqa: E402

# Verbatim model answers from release testing
RC7_ZH_ISO = '删除WS-FIN-07上可疑文件:Splunk搜索`index=* host="WS-FIN-07" ("theme.dll" OR "ls.dmp") earliest=2026-10-12T11:59:40`定位后删除'
RC7_ZH_PIPE = '立即隔离主机WS-FIN-07: Splunk里用`| makeresults | eval host="WS-FIN-07" | `确认后提交隔离工单'
RC7_EN_EPOCH = "search Splunk (e.g., `index=* src=WS-FIN-07 earliest=1791806380`) and retrieve"


def test_iso_bounds_become_splunk_forms():
    assert tidy_spl("search index=a earliest=2026-10-12T11:59:40") == "search index=a earliest=10/12/2026:11:59:40"
    assert tidy_spl("search index=a earliest=2026-10-12T11:59:40+00:00 latest=2026-10-12T13:00:00Z") \
        == "search index=a earliest=1791806380 latest=1791810000"
    assert tidy_spl('search index=a earliest="2026-10-12T11:59:40+00:00"') == "search index=a earliest=1791806380"


def test_runnable_forms_are_left_alone():
    for spl in ("search index=a earliest=1791806380", "search index=a earliest=1791806380.0 latest=1791810000",
                "search index=a earliest=10/12/2026:11:59:40", "search index=a earliest=-24h",
                'search index=a | eval note="earliest=2026-10-12T11:59:40"'):   # a string literal, not a bound
        assert tidy_spl(spl) == spl, spl


def test_trailing_pipe_is_dropped():
    assert tidy_spl('| makeresults | eval host="x" |') == '| makeresults | eval host="x"'
    assert tidy_spl("search index=a | head 5 | |  ") == "search index=a | head 5"
    assert tidy_spl("search index=a | head 5") == "search index=a | head 5"


def test_rc7_recommendations():
    assert "earliest=10/12/2026:11:59:40`" in tidy_spl_in_text(RC7_ZH_ISO)
    assert tidy_spl_in_text(RC7_ZH_PIPE) == '立即隔离主机WS-FIN-07: Splunk里用`| makeresults | eval host="WS-FIN-07"`确认后提交隔离工单'
    assert tidy_spl_in_text(RC7_EN_EPOCH) == RC7_EN_EPOCH                      # epoch already runs
    assert tidy_spl_in_text("block `cdn-static-update.com` now") == "block `cdn-static-update.com` now"


def test_tidy_result_walks_keys_and_text():
    out = tidy_result({
        "spl": "search index=a earliest=2026-10-12T11:59:40Z |",
        "rule": {"search": "index=a | stats count |", "earliest": "-5m@m"},
        "optimized_spl": "index=a latest=2026-10-12T13:00:00Z",
        "recommended_actions": [RC7_ZH_PIPE, 3, None],
        "clusters": [{"recommendation": RC7_ZH_ISO, "count": 2}],
    })
    assert out["spl"] == "search index=a earliest=1791806380"
    assert out["rule"] == {"search": "index=a | stats count", "earliest": "-5m@m"}
    assert out["optimized_spl"] == "index=a latest=1791810000"
    assert out["recommended_actions"][1:] == [3, None] and out["recommended_actions"][0].endswith("确认后提交隔离工单")
    assert "earliest=10/12/2026:11:59:40" in out["clusters"][0]["recommendation"] and out["clusters"][0]["count"] == 2


def test_router_returns_tidied_answers(monkeypatch):
    monkeypatch.setattr(copilot_providers, "resolve_providers", lambda *a, **k: [{"_provider_id": "primary"}])
    copilot_router._breakers.clear()
    monkeypatch.setattr(copilot_router, "_try_one",
                        lambda *a, **k: ({"spl": "search index=a earliest=2026-10-12T11:59:40Z |"}, "requests", None))
    result, _, _ = copilot_router.chat_json("sk", "s", "u", {})
    assert result == {"spl": "search index=a earliest=1791806380"}


DIRTY = {"spl": "search index=a earliest=2026-10-12T11:59:40Z |",
         "recommended_actions": ["run `index=a src=1.2.3.4 earliest=2026-10-12T11:59:40+00:00 | head 5 |` now"]}
CLEAN = {"spl": "search index=a earliest=1791806380",
         "recommended_actions": ["run `index=a src=1.2.3.4 earliest=1791806380 | head 5` now"]}


def _one_provider(monkeypatch):
    monkeypatch.setattr(copilot_providers, "resolve_providers", lambda *a, **k: [{"_provider_id": "primary"}])
    copilot_router._breakers.clear()


def test_agentic_engine_answer_is_tidied(monkeypatch):
    import copilot_agent
    import copilot_bootstrap

    _one_provider(monkeypatch)
    monkeypatch.setattr(copilot_bootstrap, "agentic_available", lambda: True)
    monkeypatch.setattr(copilot_agent, "agentic_chat_json", lambda *a, **k: dict(DIRTY))
    result, engine, _ = copilot_router.chat_json("sk", "s", "u", {}, tools=True)
    assert engine == "agentic" and result == CLEAN


def test_requests_engine_answer_is_tidied(monkeypatch):
    import copilot_bootstrap
    import copilot_config

    class Client:
        max_retries = 3
        last_usage = None

        def chat_json(self, system, user):
            return dict(DIRTY)

    _one_provider(monkeypatch)
    monkeypatch.setattr(copilot_bootstrap, "agentic_available", lambda: False)
    monkeypatch.setattr(copilot_config, "make_client", lambda *a, **k: Client())
    result, engine, _ = copilot_router.chat_json("sk", "s", "u", {})
    assert engine == "requests" and result == CLEAN


def test_placeholders_survive_tidy_and_restore_after(monkeypatch):
    """Tidy runs in chat_json, before any handler unmasks: a vault token inside a
    backtick span is plain text to it and restores afterwards."""
    import copilot_bootstrap
    import copilot_masking

    vault = copilot_masking.begin_vault("cloud")
    try:
        tok = vault.token("10.10.20.x", "10.10.20.57")
        answer = {"recommended_actions": [f'hunt `index=* src="{tok}" earliest=2026-10-12T11:59:40Z |` first']}
        _one_provider(monkeypatch)
        monkeypatch.setattr(copilot_bootstrap, "agentic_available", lambda: False)
        monkeypatch.setattr(copilot_router, "_try_one", lambda *a, **k: (answer, "requests", None))
        result, _, _ = copilot_router.chat_json("sk", "s", "u", {})
        assert result["recommended_actions"][0] == f'hunt `index=* src="{tok}" earliest=1791806380` first'
        shown = vault.unmask_obj(result)
    finally:
        copilot_masking.end_vault()
    assert shown["recommended_actions"][0] == 'hunt `index=* src="10.10.20.57" earliest=1791806380` first'


def test_naive_iso_keeps_the_wall_clock_like_run_spl():
    from copilot_toolguard import splunk_time_modifiers

    spl = "search index=a earliest=2026-10-12T11:59:40 latest=2026-10-12T13:00:00"
    assert tidy_spl(spl) == splunk_time_modifiers(spl) == \
        "search index=a earliest=10/12/2026:11:59:40 latest=10/12/2026:13:00:00"


def test_prose_spans_that_are_not_spl_keep_their_pipe():
    assert tidy_spl_in_text("use the `|` operator") == "use the `|` operator"
    assert tidy_spl_in_text("run `Get-Process |` on the host") == "run `Get-Process |` on the host"
    assert tidy_spl("|") == "|"                                      # never reduced to nothing
    # SPL-shaped spans still lose it; a non-SPL span still gets the ISO rewrite.
    assert tidy_spl_in_text("`index=a | head 1 |`") == "`index=a | head 1`"
    assert tidy_spl_in_text("`src=1.2.3.4 earliest=2026-10-12T11:59:40Z |`") == "`src=1.2.3.4 earliest=1791806380`"



# rc9 zh answer, recommended_actions[1..3]:
# SPL written inline after "SPL →" with no backticks, ISO bounds with an offset.
RC9_ZH_INLINE = ['重置 j.chen 账号密码，并检查该用户是否已横向登录其他主机：SPL → index=* user="j.chen" earliest=2026-10-13T05:46:42+00:00 latest=2026-10-13T07:46:42+00:00 | search NOT host=WS-FIN-07', '检查 LSASS dump 文件是否被外传（ls.dmp / l2.dmp）：SPL → index=* (file_name=*.dmp OR process_name=lsass) host=WS-FIN-07 earliest=2026-10-13T05:46:42+00:00 latest=2026-10-13T07:46:42+00:00', '在边界防火墙上封禁 C2 域名和 IP：cdn-static-update.com 及 185.220.101.4，并搜索是否还有其他主机连接至该 C2：SPL → index=* dest="185.220.101.4" earliest=2026-10-12T05:46:42+00:00 latest=2026-10-13T07:46:42+00:00']


def test_rc9_inline_spl_bounds_are_rewritten_without_backticks():
    assert [tidy_spl_in_text(a) for a in RC9_ZH_INLINE] == ['重置 j.chen 账号密码，并检查该用户是否已横向登录其他主机：SPL → index=* user="j.chen" earliest=1791870402 latest=1791877602 | search NOT host=WS-FIN-07', '检查 LSASS dump 文件是否被外传（ls.dmp / l2.dmp）：SPL → index=* (file_name=*.dmp OR process_name=lsass) host=WS-FIN-07 earliest=1791870402 latest=1791877602', '在边界防火墙上封禁 C2 域名和 IP：cdn-static-update.com 及 185.220.101.4，并搜索是否还有其他主机连接至该 C2：SPL → index=* dest="185.220.101.4" earliest=1791784002 latest=1791877602']
    assert tidy_result({"recommended_actions": RC9_ZH_INLINE})["recommended_actions"] == ['重置 j.chen 账号密码，并检查该用户是否已横向登录其他主机：SPL → index=* user="j.chen" earliest=1791870402 latest=1791877602 | search NOT host=WS-FIN-07', '检查 LSASS dump 文件是否被外传（ls.dmp / l2.dmp）：SPL → index=* (file_name=*.dmp OR process_name=lsass) host=WS-FIN-07 earliest=1791870402 latest=1791877602', '在边界防火墙上封禁 C2 域名和 IP：cdn-static-update.com 及 185.220.101.4，并搜索是否还有其他主机连接至该 C2：SPL → index=* dest="185.220.101.4" earliest=1791784002 latest=1791877602']


def test_prose_iso_times_not_on_a_bound_stay():
    for text in ("on 2026-10-13T05:46:42Z the host beaconed out",
                 "告警时间 2026-10-13T05:46:42+00:00，主机 WS-FIN-07",
                 "first seen 2026-10-12, last seen 2026-10-13T07:46:42+00:00 | escalate"):
        assert tidy_spl_in_text(text) == text
    # A bound inside eval / a string literal in prose isn't a time modifier either.
    for text in ('SPL → index=a | eval latest="2026-10-13T07:46:42Z"',
                 'note "earliest=2026-10-13T05:46:42Z" is ISO'):
        assert tidy_spl_in_text(text) == text


def test_prose_bounds_quoted_index_and_naive():
    assert tidy_spl_in_text('SPL → index=a earliest="2026-10-13T05:46:42+00:00" latest="2026-10-13T07:46:42Z"') \
        == "SPL → index=a earliest=1791870402 latest=1791877602"
    assert tidy_spl_in_text("look at _index_earliest=2026-10-13T05:46:42Z _index_latest=2026-10-13T07:46:42Z") \
        == "look at _index_earliest=1791870402 _index_latest=1791877602"
    assert tidy_spl_in_text("搜索 index=a earliest=2026-10-13T05:46:42 然后") == "搜索 index=a earliest=10/13/2026:05:46:42 然后"
    # Each line is judged alone: a pipe on an earlier line doesn't change the next.
    assert tidy_spl_in_text("a | eval x=1\nSPL → index=a earliest=2026-10-13T05:46:42Z") \
        == "a | eval x=1\nSPL → index=a earliest=1791870402"
    # Only the bound changes; the trailing pipe of inline prose SPL stays (span rule only).
    assert tidy_spl_in_text("SPL → index=a earliest=2026-10-13T05:46:42Z |") == "SPL → index=a earliest=1791870402 |"


def test_inline_bound_next_to_a_placeholder_survives_and_restores():
    import copilot_masking

    vault = copilot_masking.begin_vault("cloud")
    try:
        tok = vault.token("j***n", "j.chen")
        out = tidy_result({"recommended_actions": [f'SPL → index=* user="{tok}" earliest=2026-10-13T05:46:42+00:00']})
        assert out["recommended_actions"][0] == f'SPL → index=* user="{tok}" earliest=1791870402'
        shown = vault.unmask_obj(out)
    finally:
        copilot_masking.end_vault()
    assert shown["recommended_actions"][0] == 'SPL → index=* user="j.chen" earliest=1791870402'


def test_bounds_glued_to_cjk_are_rewritten():
    # zh models write "earliest=…至latest=…" with no space; CJK counts as \w.
    assert tidy_spl_in_text("用 index=wineventlog earliest=2026-10-13T05:46:42+00:00至latest=2026-10-13T07:46:42Z 检索") \
        == "用 index=wineventlog earliest=1791870402至latest=1791877602 检索"
    assert tidy_spl_in_text("时间earliest=2026-10-13T05:46:42Z到现在") == "时间earliest=1791870402到现在"
    assert tidy_spl("search index=a earliest=2026-10-13T05:46:42Z的") == "search index=a earliest=1791870402的"


def test_prose_rewrite_only_in_advice_fields():
    quoted = "raw: action=login latest=2026-10-13T05:46:42Z user=j.chen"
    result = {
        "summary": quoted,
        "timeline": [{"time": "2026-10-13T05:46:42Z", "event": quoted}],
        "attack_chain": [{"stage": "access", "evidence": quoted}],
        "evidence": [quoted],
        "recommended_actions": RC9_ZH_INLINE,
        "recommendation": "SPL → index=a earliest=2026-10-13T05:46:42Z",
        "next_steps": [{"action": "hunt", "detail": "index=a latest=2026-10-13T05:46:42Z"}],
        "investigation": "SPL → index=a earliest=2026-10-13T05:46:42Z",
    }
    out = tidy_result(result)
    assert out["summary"] == quoted and out["timeline"] == result["timeline"]
    assert out["attack_chain"] == result["attack_chain"] and out["evidence"] == [quoted]
    assert out["recommended_actions"] == [tidy_spl_in_text(a) for a in RC9_ZH_INLINE] != RC9_ZH_INLINE
    assert out["recommendation"] == out["investigation"] == "SPL → index=a earliest=1791870402"
    assert out["next_steps"][0]["detail"] == "index=a latest=1791870402"
    # Backtick spans are SPL wherever they are.
    assert tidy_result({"summary": "ran `index=a earliest=2026-10-13T05:46:42Z |`"}) \
        == {"summary": "ran `index=a earliest=1791870402`"}


def test_fenced_multiline_literal_keeps_its_bound():
    text = '```spl\nindex=a | eval s="a\nearliest=2026-10-13T05:46:42Z"\n```'
    assert tidy_spl_in_text(text) == text
    # After the literal closes, and outside the fence, bounds are rewritten again.
    text = '```spl\nindex=a msg="x\ny" earliest=2026-10-13T05:46:42Z\n```\nSPL → index=b latest=2026-10-13T07:46:42Z'
    assert tidy_spl_in_text(text) == \
        '```spl\nindex=a msg="x\ny" earliest=1791870402\n```\nSPL → index=b latest=1791877602'



def test_platform_action_how_and_remediation_are_advice():
    bound, epoch = "earliest=2026-10-13T05:46:42Z", "earliest=1791870402"
    reading = {"conclusion": f"forwarder lag seen ({bound})",
               "actions": [{"title": "Check lag", "why": f"rows show {bound}",
                            "how": f"SPL → index=_internal source=*metrics.log {bound}"}]}
    out = tidy_result(reading)
    assert out["actions"][0]["how"] == f"SPL → index=_internal source=*metrics.log {epoch}"
    assert out["actions"][0]["why"] == reading["actions"][0]["why"]        # restated findings
    assert out["conclusion"] == reading["conclusion"]
    assert tidy_result({"actions": [f"user ran {bound}"]}) == {"actions": [f"user ran {bound}"]}  # bare actions
    assert tidy_result({"remediation": f"rerun index=os {bound}", "evidence": f"x {bound}"}) \
        == {"remediation": f"rerun index=os {epoch}", "evidence": f"x {bound}"}


def test_date_only_mdy_in_advice():
    # rc10 zh investigation: prose SPL after "：", no backticks, date-only m/d/Y.
    adv = "回查：index=wp src_ip=10.0.0.5 earliest=10/01/2026 latest=10/13/2026:11:17:50"
    want = "回查：index=wp src_ip=10.0.0.5 earliest=10/01/2026:00:00:00 latest=10/13/2026:11:17:50"
    assert tidy_result({"recommended_actions": [adv]}) == {"recommended_actions": [want]}
    assert tidy_spl_in_text("run `index=wp earliest=10/01/2026 |`") == "run `index=wp earliest=10/01/2026:00:00:00`"
    assert tidy_result({"spl": "index=wp earliest=2026-10-01"}) == {"spl": "index=wp earliest=10/01/2026:00:00:00"}
    # quoted literal, eval and non-advice prose keep their text
    for s in ('看 msg="earliest=10/01/2026" 的事件', "`index=wp | eval earliest=\"10/01/2026\"`"):
        assert tidy_result({"recommended_actions": [s]}) == {"recommended_actions": [s]}, s
    assert tidy_result({"timeline": "log said earliest=10/01/2026"}) == {"timeline": "log said earliest=10/01/2026"}


def test_spl_notes_reach_every_spl_writing_prompt():
    import copilot_time_anchor
    from copilot_toolguard import ANALYST_SPL_NOTE, SPL_TIME_NOTE
    assert ANALYST_SPL_NOTE.startswith(SPL_TIME_NOTE) and "collect" in ANALYST_SPL_NOTE
    assert "sendalert" in ANALYST_SPL_NOTE   # E2E: advice ran | sendalert rst_update_notable
    assert "不要编 lookup 名" in ANALYST_SPL_NOTE and "用户问题" in ANALYST_SPL_NOTE and "lookup" not in SPL_TIME_NOTE   # rc11: index=main, sysmon, made-up lookups
    assert "collect" not in SPL_TIME_NOTE        # detection / NL→SPL / optimizer may write
    assert "四位年份" in SPL_TIME_NOTE and "只用一个时间范围" in SPL_TIME_NOTE
    assert "相对时间照常可用" in SPL_TIME_NOTE   # NL→SPL's -1h / -24h@h stay valid
    assert "latest 必须晚于 earliest" in SPL_TIME_NOTE   # rc11: advice had earliest == latest == the alert epoch
    note = copilot_time_anchor.prompt_note(copilot_time_anchor.parse_time("2026-10-03T15:01:59+08:00"))
    assert "四位年份" in note and "只用一个时间范围" in note and "earliest=-24h 这类相对" in note
    bin_dir = os.path.join(_ROOT, "bin")
    for name, want in (("copilot_investigate_handler", "ANALYST_SPL_NOTE"), ("copilot_triage_handler", "ANALYST_SPL_NOTE"),
                       ("copilot_autotriage", "ANALYST_SPL_NOTE"), ("copilot_explain_handler", "ANALYST_SPL_NOTE"),
                       ("copilot_platform_handler", "ANALYST_SPL_NOTE"), ("copilot_detection_handler", "SPL_TIME_NOTE"),
                       ("copilot_nl2spl_handler", "ANALYST_SPL_NOTE"), ("copilot_cmd", "ANALYST_SPL_NOTE"),
                       ("copilot_splexplain", "SPL_TIME_NOTE"), ("copilot_noise", "SPL_TIME_NOTE")):
        with open(os.path.join(bin_dir, name + ".py"), encoding="utf-8") as f:
            assert f"+ {want}" in f.read(), name
    mcp_tools = os.path.join(bin_dir, "ee", "mcp_tools.py")  # absent in the open-source tree
    if os.path.exists(mcp_tools):
        with open(mcp_tools, encoding="utf-8") as f:
            assert f.read().count("PROMPT_NOTE + ANALYST_SPL_NOTE") == 3  # explain / investigate / triage


def test_unquoted_date_and_time_joined_in_advice():
    adv = "回查：index=wp earliest=10/01/2026 14:30:00 latest=now"
    assert tidy_result({"recommended_actions": [adv]}) == \
        {"recommended_actions": ["回查：index=wp earliest=10/01/2026:14:30:00 latest=now"]}
    url = "打开 https://h/x?earliest=10/01/2026 看看"
    assert tidy_result({"recommended_actions": [url]}) == {"recommended_actions": [url]}


def test_suffixed_time_in_advice_is_left_as_written():
    for s in ("earliest=10/01/2026 14:30:00.000", "earliest=10/01/2026 14:30:00Z",
              "earliest=10/01/2026 2:30 PM", "earliest=10/01/2026 14:30 +0800"):
        adv = f"回查：index=wp {s}"
        assert tidy_result({"recommended_actions": [adv]}) == {"recommended_actions": [adv]}, s
        assert tidy_spl(f"index=wp {s}") == f"index=wp {s}", s


# rc12 en investigation recommended_actions[1..3] (investigate-final-2017rc12-en.json):
# a search term in command position -> splunkd "Unknown search command 'index'".
RC12_LEAD_PIPE = [
    "Splunk SPL \u2014 verify any proxy/DNS contact with cdn-static-update.com across all hosts: | index=rst_wp "
    'sourcetype=proxy:web url="*cdn-static-update.com*" earliest=10/13/2026:00:00:00 latest=10/14/2026:23:59:59',
    "Splunk SPL \u2014 check for additional rundll32 or pd.exe (procdump) activity from WS-FIN-07: | index=rst_wp "
    'sourcetype=wineventlog:security (Process_Command_Line="*rundll32*" OR Process_Command_Line="*pd.exe*" OR '
    'Process_Command_Line="*procdump*") Workstation_Name="WS-FIN-07" earliest=10/14/2026:00:00:00 '
    "latest=10/14/2026:23:59:59",
    "Splunk SPL \u2014 check for the same .docm file or Invoice_Q3_2026 pattern on other hosts: | index=rst_wp "
    'sourcetype=wineventlog:security Process_Command_Line="*Invoice_Q3*" earliest=10/13/2026:00:00:00 '
    "latest=10/14/2026:23:59:59",
]


def _splunkd_stub(sk, spl, user=None, timeout=None):
    """Rejects what splunkd rejects here: a leading pipe not followed by a command."""
    import re
    m = re.match(r"\s*\|\s*([A-Za-z_]+)", spl)
    return f"Unknown search command '{m.group(1)}'" if m and m.group(1).lower() not in (
        "search", "tstats", "inputlookup", "makeresults") else None


def test_rc12_leading_pipe_advice_is_fixed_before_the_check():
    import copilot_splcheck
    from copilot_toolguard import advice_spl
    result = tidy_result({"recommended_actions": ["Isolate WS-FIN-07."] + RC12_LEAD_PIPE})
    for before, after in zip(RC12_LEAD_PIPE, result["recommended_actions"][1:]):
        assert after == before.replace(": | index=", ": index=")
        assert [s for s, _ in advice_spl(after)][0].startswith("index=rst_wp sourcetype=")
    copilot_splcheck.mark_actions(result, "sk", parse=_splunkd_stub)
    assert "spl_check" not in result
    # the stub does reject the rc12 originals
    raw = {"recommended_actions": list(RC12_LEAD_PIPE)}
    copilot_splcheck.mark_actions(raw, "sk", parse=_splunkd_stub)
    assert sorted(raw["spl_check"]) == ["0", "1", "2"]


def test_leading_pipe_search_terms_in_backticks_and_spl_keys():
    assert tidy_spl('| sourcetype=proxy:web url="*x*"') == 'sourcetype=proxy:web url="*x*"'
    assert tidy_spl('| "cdn-static-update.com" | stats count') == '"cdn-static-update.com" | stats count'
    assert tidy_spl("|host=WS-FIN-07") == "host=WS-FIN-07"
    for term in ("source=a", "eventtype=b", "tag=c", "earliest=-1h", "INDEX=a"):
        assert tidy_spl(f"| {term} | head 5") == f"{term} | head 5"
    assert tidy_spl_in_text("Run `| index=a host=b` now") == "Run `index=a host=b` now"
    assert tidy_result({"spl": "| index=a"}) == {"spl": "index=a"}


def test_leading_pipe_commands_untouched():
    for spl in ("| tstats count where index=a by host", "| inputlookup assets.csv", "| makeresults",
                "| search index=a", "index=a | search host=b", "index=a | stats count by host",
                "| tags", "| sourcetypes"):
        assert tidy_spl(spl) == spl
        assert tidy_spl_in_text(f"Run: {spl}", prose=True) == f"Run: {spl}"
    # only the snippet's start: a later `| index=` is left for the check to flag
    assert tidy_spl_in_text("Run: index=a | index=b", prose=True) == "Run: index=a | index=b"
    # outside advice, prose isn't touched
    assert tidy_result({"summary": "seen: | index=a"}) == {"summary": "seen: | index=a"}


def test_prose_keeps_the_pipe_unless_the_lead_is_index():
    """advice_spl finds an unpiped prose run only from `index=`: dropping the pipe
    before `sourcetype=` would leave the check just the `| stats …` tail."""
    from copilot_toolguard import advice_spl
    zh = "检索: | sourcetype=linux:secure src=10.1.1.1 | stats count by user，确认"
    en = "Run | host=web01 earliest=-1h | stats count by src. Then escalate."
    for text, spl in ((zh, "| sourcetype=linux:secure src=10.1.1.1 | stats count by user"),
                      (en, "| host=web01 earliest=-1h | stats count by src")):
        out = tidy_result({"recommended_actions": [text]})["recommended_actions"][0]
        assert out == text
        assert [s for s, _ in advice_spl(out)] == [spl]
