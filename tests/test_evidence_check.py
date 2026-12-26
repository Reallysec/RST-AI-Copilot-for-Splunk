# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Post-hoc evidence check on investigation conclusions (2.0.17, run-facts #8)."""
from __future__ import annotations
import pytest

import json
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(_ROOT, "bin"), os.path.join(_ROOT, "bin", "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import copilot_evidence_check as ec  # noqa: E402
import copilot_investigate_handler as inv  # noqa: E402
import copilot_masking  # noqa: E402

# Run R3 in miniature: the beacon really started 15:01:59 from j.chen on
# WS-FIN-07; the report put it ~47 min after a 15:40 login, from deploy on a
# host that appears nowhere in the evidence.
ROWS = [
    {"_time": "2026-10-11T15:01:59.000+08:00", "user": "j.chen", "host": "WS-FIN-07",
     "dest_ip": "185.220.101.4", "process": "powershell.exe"},
]
ALERT = json.dumps({"_time": "2026-10-11T15:40:12+08:00", "user": "deploy", "src_ip": "10.0.0.5"})


def _verdict(result, sources=(ALERT, None, None, ROWS)):
    out = ec.check(result, list(sources))
    return {(i["section"], i["index"]): i["values"] for i in out["items"]}, out


def test_entities_from_mixed_cjk_text():
    got = ec.entities("j.chen 在 WS-FIN-07 上运行 powershell.exe 连接 185.220.101.4，"
                      "见 https://evil.example.com/a?b=1，CORP\\jchen，svc_backup，T1071.001，brute-force，e.g. 10.10.20.x")
    assert got == ["https://evil.example.com/a?b=1", "CORP\\jchen", "10.10.20.x", "185.220.101.4",
                   "j.chen", "powershell.exe", "WS-FIN-07", "svc_backup"]


def test_r3_fabricated_time_and_host_are_unverified():
    result = {
        "timeline": [
            {"time": "2026-10-11 15:02:30", "event": "WS-FIN-07 上 j.chen 启动 powershell.exe 连接 185.220.101.4"},
            {"time": "2026-10-11T16:27:00+08:00", "event": "deploy 在 SRV-DEP-01 建立 C2 信标"},
        ],
        "affected_assets": [{"type": "host", "id": "WS-FIN-07"}, {"type": "host", "id": "SRV-DEP-01"},
                            {"type": "user", "id": "Deploy"}],
        "attack_chain": [{"phase": "C2", "evidence": "185.220.101.4 心跳"}],
        "mitre_techniques": [{"id": "T1071", "evidence": "连到 evil.example.com"}],
    }
    v, out = _verdict(result)
    assert v == {
        ("timeline", 1): ["2026-10-11T16:27:00+08:00", "SRV-DEP-01"],
        ("affected_assets", 1): ["SRV-DEP-01"],
        ("mitre_techniques", 0): ["evil.example.com"],
    }
    assert out["checked"] == 7 and out["unverified"] == 3  # case-insensitive: Deploy == deploy


def test_time_tolerance_zones_and_clock_only():
    def ok(t):
        return ("timeline", 0) not in _verdict({"timeline": [{"time": t, "event": "x"}]})[0]

    assert ok("2026-10-11T15:03:59+08:00")      # +2 min edge
    assert not ok("2026-10-11T15:04:01+08:00")  # past tolerance
    assert ok("2026-10-11T07:02:00Z")           # same instant, UTC
    assert ok("2026-10-11 15:02:00")            # naive wall clock as logged
    assert ok("2026-10-11 07:02:00")            # naive, read as UTC
    assert ok("15:01")                          # clock only
    assert not ok("12:00")
    # Not a time at all -> nothing to check, item not counted.
    _, out = _verdict({"timeline": [{"time": "登录后约 47 分钟", "event": "信标"}]})
    assert out["checked"] == 0


def test_epoch_and_ip_normalisation():
    rows = [{"_time": "1760166119", "src": "2001:db8:0:0:0:0:0:1"}]  # 2025-10-11T07:01:59Z
    v, _ = _verdict({"timeline": [{"time": "2025-10-11T07:03:00Z", "event": "来自 2001:db8::1"}]},
                    (None, None, None, rows))
    assert v == {}


def test_items_without_claims_are_not_counted():
    _, out = _verdict({"attack_chain": [{"phase": "侦察", "evidence": "大量失败登录"}], "timeline": []})
    assert out == {"version": 1, "checked": 0, "unverified": 0, "items": []}


def test_invented_placeholder_shape_is_unverified():
    v, _ = _verdict({"attack_chain": [{"phase": "C2", "evidence": "10.10.20.x 与 j***n 通信"}]})
    assert v == {("attack_chain", 0): ["10.10.20.x", "j***n"]}


def test_handler_compares_unmasked_and_never_stores_evidence():
    vault = copilot_masking.begin_vault("cloud")
    try:
        host_tok = vault.token("W***7", "WS-FIN-07")
        calls = [{"tool": "run_spl", "ok": True, "spl": "search x", "evidence": [{"host": host_tok, "n": "42"}]},
                 {"tool": "run_spl", "ok": False, "evidence": [{"host": "SRV-DEP-01"}]}]  # failed call: not evidence
        result = {"affected_assets": [{"type": "host", "id": "WS-FIN-07"}, {"type": "host", "id": "SRV-DEP-01"}]}
        inv.attach_evidence_check(result, vault, "{}", None, None, calls)
    finally:
        copilot_masking.end_vault()
    assert result["evidence_check"]["items"] == [{"section": "affected_assets", "index": 1, "values": ["SRV-DEP-01"]}]
    assert "42" not in json.dumps(result)  # evidence rows themselves are not persisted
    assert calls[0]["evidence"] == [{"host": host_tok, "n": "42"}]  # trace left tokenised


def test_handler_check_failure_leaves_result_unannotated(monkeypatch):
    def boom(*a):
        raise RuntimeError("x")

    monkeypatch.setattr(ec, "check", boom)
    result = {"timeline": []}
    inv.attach_evidence_check(result, None, "{}", None, None, [])
    assert result == {"timeline": []}


def test_entities_glued_to_cjk_are_still_found():
    h = "a" * 64
    assert ec.entities(f"用户jchen@corp.com登录，哈希{h}出现，账号CORP\\jchen执行") == \
        ["jchen@corp.com", "CORP\\jchen", h]
    v, _ = _verdict({"attack_chain": [{"evidence": f"哈希{h}出现"}]})
    assert v == {("attack_chain", 0): [h]}


def test_long_adversarial_claims_stay_fast():
    import time
    t0 = time.monotonic()
    for s in ("a-" * 20000 + "-", "a." * 20000 + "1", "x" * 40000, "a@" + "a." * 20000, "1:" * 20000):
        ec.entities(s)
    ec.check({"timeline": [{"time": "14:03", "event": "a-" * 20000}] * 50}, [ALERT, ROWS])
    assert time.monotonic() - t0 < 2.0


def test_malformed_sections_are_skipped_not_fatal():
    out = ec.check({"timeline": 5, "affected_assets": "WS-FIN-07", "attack_chain": {"evidence": "x-1"},
                    "mitre_techniques": None}, [ALERT])
    assert out == {"version": 1, "checked": 0, "unverified": 0, "items": []}


def test_handler_check_failure_logs_no_value(monkeypatch, caplog):
    def boom(*a):
        raise ValueError("no such host jchen-laptop")
    monkeypatch.setattr(ec, "check", boom)
    inv.attach_evidence_check({"timeline": []}, None, "{}", None, None, [])
    assert "jchen" not in caplog.text and "ValueError" in caplog.text


def test_millisecond_epochs_and_zoned_claims_against_zoneless_times():
    corpus = ec.Corpus([json.dumps({"_time": 1791738000123, "t2": "2026-10-11 07:01:59"})])
    # 1791738000 = 2026-10-11T17:00:00Z
    assert corpus.has_time("2026-10-11T17:01:00Z") is True
    assert corpus.has_time("2026-10-11T15:01:59+08:00") is True   # = 07:01:59 UTC, source zone-less
    assert corpus.has_time("2026-10-11T18:00:00Z") is False


def test_every_masking_shape_left_in_a_claim_is_unverified():
    v, _ = _verdict({"attack_chain": [{"evidence": "10.10.x.x登录，2001:db8:1:2::x 与 jc***n、j*@corp.com、10.10.20.x通信"}]})
    assert v == {("attack_chain", 0): ["10.10.x.x", "2001:db8:1:2::x", "jc***n", "j*@corp.com", "10.10.20.x"]}


def test_ipv4_mapped_ipv6_is_read_whole():
    """Cut at the first '.', ::ffff:10.9.9.9 and ::ffff:10.1.2.3 both read as
    ::ffff:10, so a fabricated mapped address passed as seen."""
    v, _ = _verdict({"attack_chain": [{"evidence": "连接 ::ffff:10.9.9.9"}]},
                    sources=(json.dumps({"src": "::ffff:10.1.2.3"}),))
    assert v == {("attack_chain", 0): ["10.9.9.9", "::ffff:10.9.9.9"]}


def test_fallback_corpus_is_only_what_the_fallback_prompt_carried():
    calls = [{"tool": "run_spl", "ok": True, "evidence": [{"host": "WS-FIN-07"}]},
             {"tool": "run_spl", "ok": True, "evidence": [{"host": "SRV-DEP-01"}]}]
    assert inv.answered_from("agentic", calls, 0) == calls
    assert inv.answered_from("requests", calls, 1) == calls[:1]   # 2nd didn't fit MAX_CONTEXT_LEN
    assert inv.answered_from("requests", calls, 0) == []
    result = {"affected_assets": [{"type": "host", "id": "SRV-DEP-01"}]}
    inv.attach_evidence_check(result, None, "{}", None, None, inv.answered_from("requests", calls, 1))
    assert result["evidence_check"]["unverified"] == 1


def test_claims_from_field_samples_kb_and_assets_are_backed():
    calls = [{"tool": "get_fields", "ok": True, "evidence": json.dumps([{"field": "host", "samples": ["WS-FIN-07"]}])},
             {"tool": "lookup_asset", "ok": True, "evidence": json.dumps({"asset": {"owner": "fin-ops_team"}})},
             {"tool": "search_kb", "ok": True, "evidence": '[{"title": "VPN", "text": "vpn-gw-02 is the exit'}]
    result = {"affected_assets": [{"type": "host", "id": "WS-FIN-07"}],
              "attack_chain": [{"evidence": "fin-ops_team 负责的主机经 vpn-gw-02 外联"}]}
    inv.attach_evidence_check(result, None, "{}", None, None, calls)
    assert result["evidence_check"]["unverified"] == 0 and result["evidence_check"]["checked"] == 2


def test_fallback_still_reuses_run_spl_rows_only():
    calls = [{"tool": "get_fields", "ok": True, "evidence": '[{"field": "host"}]'},
             {"tool": "run_spl", "ok": True, "spl": "search index=a", "evidence": [{"x": 1}]}]
    text, n, rows = inv.evidence_context(calls, "airgapped")
    assert (n, rows) == (1, 1) and "field" not in text
    assert inv.count_context(None, "agentic", calls, 0) == 1
    assert inv.answered_from("requests", calls, 1) == calls[1:]


def test_incident_markdown_carries_the_unverified_marks():
    import copilot_incident
    inv_doc = {"timeline": [{"time": "15:02", "event": "a"}, {"time": "16:27", "event": "b"}],
               "attack_chain": [{"phase": "C2", "evidence": "c"}],
               "mitre_techniques": [{"id": "T1071", "name": "n", "evidence": "d"}],
               "affected_assets": [{"type": "host", "id": "SRV-DEP-01"}],
               "evidence_check": {"items": [{"section": "timeline", "index": 1, "values": ["16:27"]},
                                            {"section": "mitre_techniques", "index": 0, "values": ["x"]},
                                            {"section": "affected_assets", "index": 0, "values": ["SRV-DEP-01"]},
                                            "junk"]}}
    md = copilot_incident.render_markdown({}, inv_doc)
    assert "**15:02** — a\n" in md and "**16:27** — b（未核实）" in md and "— c\n" in md
    assert "| d（未核实） |" in md and "`SRV-DEP-01`（未核实）" in md
    assert "未核实" not in copilot_incident.render_markdown({}, dict(inv_doc, evidence_check="bad"))


def test_a_value_inside_a_longer_one_is_not_evidence():
    corpus = ec.Corpus([json.dumps({"host": "web-10", "dst": "10.1.2.30", "msg": "主机WS-FIN-07登录 ws-fin-07.corp.com"})])
    assert corpus.has("web-1") is False and corpus.has("10.1.2.3") is False
    assert corpus.has("WS-FIN-07") is True and corpus.has("web-10") is True and corpus.has("corp.com") is True


_FLAGGED = {"summary": "s", "recommended_actions": ["隔离 SRV-DEP-01"],
            "timeline": [{"time": "16:27", "event": "b"}],
            "affected_assets": [{"type": "host", "id": "SRV-DEP-01"}],
            "evidence_check": {"items": [{"section": "timeline", "index": 0, "values": ["16:27"]},
                                         {"section": "affected_assets", "index": 0, "values": ["SRV-DEP-01"]}]}}


def test_incident_markdown_marks_and_counts_in_the_output_language():
    import copilot_incident
    en = copilot_incident.render_markdown({}, _FLAGGED, lang="en")
    assert "> 2 claims not found in the retrieved evidence" in en
    assert "**16:27** — b (unverified)" in en and "`SRV-DEP-01` (unverified)" in en
    assert "隔离 SRV-DEP-01\n" in en  # recommended actions stay unchecked
    zh = copilot_incident.render_markdown({}, _FLAGGED)
    assert "> 2 项说法未在检索证据中找到" in zh and zh.index("项说法") < zh.index("## 执行摘要")
    one = dict(_FLAGGED, evidence_check={"items": _FLAGGED["evidence_check"]["items"][:1]})
    assert "> 1 claim not found" in copilot_incident.render_markdown({}, one, lang="en")
    assert "> " not in copilot_incident.render_markdown({}, {"timeline": []}, lang="en")


class _Res:
    def __init__(self):
        self.data = {}

    def append(self, k, v):
        self.data[k] = v


def _inv_handler(monkeypatch, args):
    import copilot_reports
    h = inv.CopilotInvestigateHandler.__new__(inv.CopilotInvestigateHandler)
    h.getSessionKey = lambda: "sk"
    h.userName = "alice"
    h.callerArgs = type("A", (), {"data": {k: [v] for k, v in args.items()}})()
    monkeypatch.setattr(copilot_reports, "report_language", lambda sk: "en")
    monkeypatch.setattr(inv, "KVStore", lambda sk: None)
    monkeypatch.setattr(inv, "audit_record", lambda *a, **k: None)
    return h


def test_ticket_body_carries_the_caveats(monkeypatch):
    import copilot_notify_handler
    sent = {}

    def create_ticket(handler, sk, kv, **k):
        sent.update(k)
        return {"key": "INC1"}
    monkeypatch.setattr(copilot_notify_handler, "create_ticket", create_ticket)
    h = _inv_handler(monkeypatch, {"investigation": json.dumps(_FLAGGED)})
    h._create_ticket({"result": _Res()})
    assert "2 claims not found in the retrieved evidence" in sent["markdown"]
    assert "`SRV-DEP-01` (unverified)" in sent["markdown"]


def test_notify_card_carries_the_caveats(monkeypatch):
    import copilot_notify
    cards = []
    monkeypatch.setattr(copilot_notify, "notify_language", lambda sk: "en")
    monkeypatch.setattr(copilot_notify, "dispatch_alert", lambda kv, sk, card, ref, lang=None: cards.append(card) or 1)
    h = _inv_handler(monkeypatch, {"investigation": json.dumps(_FLAGGED)})
    h._notify({"result": _Res()})
    card, = cards
    assert card["attack_intent"] == "2 claims not found in the retrieved evidence\ns"
    assert card["entity"] == "SRV-DEP-01 (unverified)" and card["recommendation"] == "隔离 SRV-DEP-01"
    cards.clear()
    h = _inv_handler(monkeypatch, {"investigation": json.dumps({"summary": "s", "affected_assets": [{"id": "a"}]})})
    h._notify({"result": _Res()})
    assert cards[0]["attack_intent"] == "s" and cards[0]["entity"] == "a"


def test_incident_report_generate_passes_the_language_through():
    ir = pytest.importorskip("ee.incident_report")
    md = ir.generate("sk", {}, _FLAGGED, want_exec=False, lang="en")["markdown"]
    assert "(unverified)" in md and "2 claims not found" in md


def test_url_stops_at_full_width_punctuation_and_paths_give_no_fragments():
    """ent rc1 false positives: ld.ps1（DownloadString... and a path fragment n<bs>AppData."""
    bs = chr(92)
    text = ("下载 https://cdn-static-update.com/u/ld.ps1（DownloadString）后写入 "
            f"C:{bs}Users{bs}j***n{bs}AppData{bs}Local{bs}x.exe，账号 CORP{bs}jchen 登录")
    got = ec.entities(text)
    assert "https://cdn-static-update.com/u/ld.ps1" in got
    assert f"CORP{bs}jchen" in got and "j***n" in got
    assert not any("（" in g or g.startswith(("n" + bs, "Users" + bs, "j***n" + bs)) for g in got), got


# ---------------- one time parser with the anchor (copilot_time_anchor.find_times)
def _time_ok(claim, rows):
    out = ec.check({"timeline": [{"time": claim, "event": "x"}]}, [None, None, None, rows])
    return out["checked"] == 1 and not out["items"]


def test_splunk_display_and_zone_name_evidence_times_back_claims():
    # Evidence in m/d/Y (convert ctime / ES views) or rendered with a zone name.
    mdy = [{"firstTime": "10/12/2026 09:09:37"}]
    gmt = [{"_time": "2026-10-12 09:09:37.000 GMT"}]
    mod = [{"raw": "x earliest=10/12/2026:09:09:37 y"}]
    for rows in (mdy, gmt, mod):
        assert _time_ok("2026-10-12T09:10:30Z", rows), rows       # ISO claim, within 2 min
        assert _time_ok("2026-10-12 09:09:37", rows), rows
        assert _time_ok("09:10", rows), rows                       # clock-only claim
        assert not _time_ok("2026-10-12T09:20:00Z", rows), rows    # outside tolerance
    # The claim itself in a Splunk form.
    iso_rows = [{"_time": "2026-10-12T09:09:37.000+00:00"}]
    assert _time_ok("10/12/2026 09:09:37", iso_rows)
    assert _time_ok("2026-10-12 09:09:37.000 GMT", iso_rows)


def test_real_es_notable_times_back_claims():
    notable = {"_time": "2026-10-05T12:52:28.000+00:00", "orig_time": "1791204748.0", "time": "1791204748",
               "info_min_time": "0.000", "info_max_time": "+Infinity"}
    assert _time_ok("2026-10-05T12:53:00Z", [notable])
    assert _time_ok("10/05/2026 12:52:28", [notable])
    assert not _time_ok("1970-01-01T00:00:00Z", [notable])          # info_min_time "0.000" is no time


def test_wall_clock_semantics_kept():
    # Zone-less evidence vs a zoned claim: compared as written and as UTC.
    rows = [{"firstTime": "10/12/2026 17:09:37"}]
    assert _time_ok("2026-10-12T17:09:37+08:00", rows)                # same wall clock
    assert _time_ok("2026-10-12T09:09:37Z", [{"firstTime": "10/12/2026 09:09:37"}])
    # A word after a time is not swallowed as a zone.
    assert _time_ok("2026-10-12T09:09:37Z", [{"raw": "10/12/2026 09:09:37 PowerShell started"}])


def test_dated_claims_that_do_not_parse_stay_unverified():
    rows = [{"_time": "2026-10-12T10:00:00Z"}]
    for claim in ("1999-10-12 10:00:00Z", "2026-13-45 10:00"):   # wrong year / impossible date
        out = ec.check({"timeline": [{"time": claim, "event": "x"}]}, [None, None, None, rows])
        assert out["checked"] == 1 and out["items"], claim
    assert _time_ok("10:00", rows)                                  # clock-only claims still match


# rc8 en: "Update Splunk notable event 33598892" — an id in no row or alert —
# passed 20/0 because recommendations weren't checked and a bare number is no entity.
ID_ROWS = [{"_time": "2026-10-12T13:38:49Z", "EventCode": "4688", "RecordNumber": "778899",
            "host": "WS-FIN-07", "user": "j.chen"}]


def test_labelled_identifiers_are_entities():
    assert ec.entities("Update Splunk notable event 33598892 to CRITICAL") == ["33598892"]
    assert ec.entities("EventCode 4688 on WS-FIN-07") == ["4688", "WS-FIN-07"]
    assert ec.entities("Event ID: 4624") == ["4624"]
    assert ec.entities("ticket INC0012345 opened") == ["INC0012345"]
    assert ec.entities("记录号 778899 显示") == ["778899"]
    assert ec.entities('rule "WP - Suspicious PowerShell Download" fired') == ["WP - Suspicious PowerShell Download"]
    # Counts, sizes, dates and IPs after a label are not identifiers.
    for text in ("alert 2 of 5", "case 2026-10-12", "PID 4321 spawned a 48KB payload in 7 days",
                 "Create a correlation search named 'Office spawns PowerShell'"):
        assert ec.entities(text) == [], text
    assert ec.entities("incident response for 10.1.2.3") == ["10.1.2.3"]


def test_invented_notable_id_in_a_recommendation_is_unverified():
    result = {"recommended_actions": [
        "Isolate WS-FIN-07 from the network",
        "Update Splunk notable event 33598892 to CRITICAL and assign to IR team",
        "Review record 778899 for the logon session",
    ]}
    got, out = _verdict(result, (None, None, None, ID_ROWS))
    assert got == {("recommended_actions", 1): ["33598892"]}
    assert out["checked"] == 2                       # the isolate step names no identifier


def test_recommendations_are_checked_for_identifiers_only():
    # A hunting query names hosts / fields / codes that aren't in the rows on purpose.
    result = {"recommended_actions": [
        "index=rst_wp EventCode=4625 host=DC-02 | stats count by user, decoded_command",
    ], "summary": "j.chen on WS-FIN-07 ran an encoded PowerShell (EventCode 4688)."}
    got, out = _verdict(result, (None, None, None, ID_ROWS))
    assert got == {} and out["checked"] == 0


def test_summary_id_and_event_codes_in_facts():
    result = {
        "summary": "Matches incident INC0099999 from last week.",
        "timeline": [{"time": "2026-10-12T13:38:49Z", "event": "powershell spawned (EventCode 4688)"},
                     {"time": "2026-10-12T13:38:49Z", "event": "logon (EventCode 4624)"}],
    }
    got, _ = _verdict(result, (None, None, None, ID_ROWS))
    assert got == {("summary", 0): ["INC0099999"], ("timeline", 1): ["4624"]}


def test_report_marks_an_unverified_recommendation():
    import copilot_incident
    inv_doc = {"recommended_actions": ["Isolate WS-FIN-07", "Update notable event 33598892"],
               "evidence_check": {"version": 1, "checked": 1, "unverified": 1,
                                  "items": [{"section": "recommended_actions", "index": 1, "values": ["33598892"]}]}}
    md = copilot_incident.render_markdown({}, inv_doc, lang="en")
    assert "2. Update notable event 33598892 (unverified)" in md
    assert "1. Isolate WS-FIN-07\n" in md


# A stats search drops the filter field: `EventCode=4624 | stats count by user`
# returns no EventCode column, yet backs "EventCode 4624" for the users it lists.
def _stats_calls(row_count=2):
    return [{"tool": "run_spl", "ok": True, "row_count": row_count,
             "spl": 'search index=wp EventCode=4624 src_ip="10.9.9.9" | stats count by user',
             "evidence": [{"user": "j.chen", "count": "3"}] if row_count else []}]


def _check_with_calls(result, calls):
    inv.attach_evidence_check(result, None, "{}", None, None, calls)
    return {(i["section"], i["index"]): i["values"] for i in result["evidence_check"]["items"]}


def test_identifier_backed_by_the_spl_of_a_search_that_returned_rows():
    result = {"timeline": [{"time": "", "event": "j.chen logged on (EventCode 4624)"},
                           {"time": "", "event": "j.chen failed to log on (EventCode 4625)"},
                           {"time": "", "event": "j.chen logged on from 10.9.9.9"}]}
    got = _check_with_calls(result, _stats_calls())
    assert ("timeline", 0) not in got                       # 4624: in the SPL of a search with hits
    assert got[("timeline", 1)] == ["4625"]                 # never searched
    assert got[("timeline", 2)] == ["10.9.9.9"]             # only identifiers are backed by SPL, not IPs


def test_spl_of_a_search_with_no_rows_backs_nothing():
    result = {"timeline": [{"time": "", "event": "logon (EventCode 4624)"}]}
    assert _check_with_calls(result, _stats_calls(row_count=0)) == {("timeline", 0): ["4624"]}


def test_searched_spl_is_compared_unmasked(monkeypatch):
    seen = {}
    real_check = ec.check

    def spy(result, sources, searched=()):
        seen["searched"] = list(searched)
        return real_check(result, sources, searched)
    monkeypatch.setattr(ec, "check", spy)
    vault = copilot_masking.begin_vault("cloud")
    try:
        spl = copilot_masking.mask_spl('search EventCode=4624 user="j.chen" | stats count by host', "cloud")
        assert "j.chen" not in spl
        calls = [{"tool": "run_spl", "ok": True, "row_count": 1, "spl": spl, "evidence": [{"host": "WS-FIN-07"}]}]
        result = {"timeline": [{"time": "", "event": "logon on WS-FIN-07 (EventCode 4624)"}]}
        inv.attach_evidence_check(result, vault, "{}", None, None, calls)
    finally:
        copilot_masking.end_vault()
    assert "j.chen" in seen["searched"][0] and "#" not in seen["searched"][0]
    assert calls[0]["spl"] == spl                               # the trace keeps the tokenised SPL
    assert result["evidence_check"]["items"] == []


def test_report_marks_a_flagged_summary_and_fp_reason_inline():
    import copilot_incident
    inv_doc = {"summary": "Matches incident INC0099999.", "is_likely_false_positive": True,
               "false_positive_reason": "Same as ticket INC0088888.",
               "evidence_check": {"version": 1, "checked": 2, "unverified": 2, "items": [
                   {"section": "summary", "index": 0, "values": ["INC0099999"]},
                   {"section": "false_positive_reason", "index": 0, "values": ["INC0088888"]}]}}
    md = copilot_incident.render_markdown({}, inv_doc, lang="en")
    assert md.count("Matches incident INC0099999. (unverified)") == 2     # executive summary fallback + conclusion
    assert "Same as ticket INC0088888. (unverified)" in md
    assert "2 claims not found in the retrieved evidence" in md
    clean = copilot_incident.render_markdown({}, dict(inv_doc, evidence_check=None), lang="en")
    assert "unverified" not in clean


def _card_inv():
    return {"summary": "Matches incident INC0099999.", "alert_type": "Encoded PowerShell",
            "affected_assets": [{"type": "host", "id": "WS-FIN-07"}],
            "recommended_actions": ["Isolate WS-FIN-07", "Update notable event 33598892", "Reset j.chen"],
            "evidence_check": {"version": 1, "checked": 3, "unverified": 2, "items": [
                {"section": "summary", "index": 0, "values": ["INC0099999"]},
                {"section": "recommended_actions", "index": 1, "values": ["33598892"]}]}}


def test_notify_card_marks_flagged_summary_and_actions_in_both_languages():
    import copilot_incident
    for lang, mark in (("en", " (unverified)"), ("zh", "（未核实）")):
        card = copilot_incident.conclusion_card(_card_inv(), "", lang)
        intent = card["attack_intent"].split("\n")
        assert intent[0] == copilot_incident.unverified_note(_card_inv(), lang)   # the count leads
        assert intent[1] == "Matches incident INC0099999." + mark
        rec = card["recommendation"]
        assert "Update notable event 33598892" + mark in rec
        assert "Isolate WS-FIN-07" + mark not in rec and "Reset j.chen" + mark not in rec
        assert card["entity"] == "WS-FIN-07"                                     # not flagged


def test_notify_card_unmarked_without_a_check_and_markdown_wins():
    import copilot_incident
    inv = dict(_card_inv(), evidence_check=None)
    card = copilot_incident.conclusion_card(inv, "", "en")
    assert "unverified" not in card["attack_intent"] + card["recommendation"]
    assert card["attack_intent"] == "Matches incident INC0099999."
    assert copilot_incident.conclusion_card(_card_inv(), "# report", "en")["recommendation"] == "# report"


def test_label_without_a_marker_needs_an_id_shaped_value():
    for text in ("in case 2026 we see more logons", "the job 100 times faster", "alert 4688 fired"):
        assert ec.entities(text) == [], text
    for text, want in (("case #2026", "2026"), ("job: 100", "100"), ("case no. 2026", "2026"),
                       ("alert id 4688", "4688"), ("notable id=331", "331"), ("sid 331", "331")):
        assert ec.entities(text) == [want], text
    assert ec.identifiers("case 12345 and alert ab12") == ["12345", "ab12"]


def test_negated_terms_of_a_searched_spl_back_nothing():
    result = {"summary": "Matches notable event 33598892."}
    for spl in ("search index=notable NOT notable_id=33598892 | stats count",
                "search index=notable notable_id!=33598892 | stats count",
                'search index=notable notable_id != "33598892" | stats count',
                "search index=notable NOT (urgency=high OR rule_id=33598892) | stats count",
                "search index=notable notable_id NOT IN (1, 33598892) | stats count"):
        calls = [{"tool": "run_spl", "ok": True, "row_count": 1, "spl": spl, "evidence": [{"count": "4"}]}]
        assert _check_with_calls(dict(result), calls) == {("summary", 0): ["33598892"]}, spl
    calls = [{"tool": "run_spl", "ok": True, "row_count": 1, "evidence": [{"count": "4"}],
              "spl": "search index=notable NOT urgency=low notable_id=33598892 | stats count"}]
    assert _check_with_calls(dict(result), calls) == {}


def test_strong_bare_labels_take_any_id_value():
    for text, want in (("notable 4711", ["4711"]), ("ticket 9981", ["9981"]), ("record 4711", ["4711"]),
                       ("incident 812 closed", ["812"])):
        assert ec.identifiers(text) == want, text
    for text in ("in case 2026 we see more", "the job 100 times faster", "alert 2026 fired", "ticket 12 opened"):
        assert ec.identifiers(text) == [], text


def test_hex_and_uuid_ids_starting_with_a_digit():
    uuid = "7a1b2c3d-4e5f-4a6b-8c9d-0e1f2a3b4c5d"
    assert ec.identifiers("notable " + uuid) == [uuid]
    assert ec.identifiers("alert id 4f3a9b2c") == ["4f3a9b2c"]
    assert ec.identifiers("case 2026-10-12 review") == []


def test_bare_cjk_label_needs_an_id_shaped_value():
    assert ec.identifiers("更新事件 33598892") == ["33598892"]
    assert ec.identifiers("告警 33598892 未处理") == ["33598892"]
    assert ec.identifiers("告警ab12已关闭") == ["ab12"]
    for text in ("事件 2026", "告警 3 条", "事件代码 4624"):
        assert ec.identifiers(text) == [], text


def test_more_negated_forms_back_nothing():
    for spl in ("search NOT notable_id IN (4711)",
                'search * | where NOT match(id,"4711")',
                'search * | where NOT like(id, "%4711%")',
                "search NOT id = 4711",
                "search NOT id==4711",
                "search NOT [search id=4711 | fields id]",
                "search NOT [search (id=4711) | fields id] host=a"):
        assert "4711" not in ec._drop_negated(spl), spl
    assert "host=a" in ec._drop_negated("search NOT [search (id=4711) | fields id] host=a")


def test_quoted_text_is_not_negation():
    assert ec._drop_negated('msg="a != b" id=4711') == 'msg="a != b" id=4711'
    assert ec._drop_negated('msg="this is NOT 4711 here"') == 'msg="this is NOT 4711 here"'
    assert ec._drop_negated(r'msg="say \"NOT\" 1" NOT id=4711 x=2') == r'msg="say \"NOT\" 1"   x=2'
    assert "4711" not in ec._drop_negated('NOT msg="a b" id!="4711"')


def test_drop_negated_stays_linear():
    import time
    for spl in ("NOT " * 12500, '"' * 50000, "NOT (" * 10000, "a != " * 10000, "NOT x IN (" * 5000,
                "NOT [" * 10000, '\\"' * 25000, "NOT a=" * 8000, "(" * 50000):
        t = time.perf_counter()
        ec._drop_negated(spl)
        assert time.perf_counter() - t < 0.05, spl[:12]


def test_mitre_technique_ids_are_not_instance_ids():
    for text in ("该告警 T1059 命令执行", "事件 T1003 凭证转储", "alert T1059 fired", "case T1003.001 open"):
        assert ec.identifiers(text) == [], text
    assert ec.identifiers("alert ab12 fired") == ["ab12"]


def test_counts_after_a_label_are_not_ids():
    for text in ("a notable 300% increase", "a notable 1500 failed logins", "a record 12000 login attempts",
                 "record 500 bytes", "ticket 4096 KB attached", "notable 1500 events", "共记录 12345 条日志",
                 "告警 12345 次", "notable 300 %"):
        assert ec.identifiers(text) == [], text
    for text, want in (("notable 4711", "4711"), ("ticket 9981", "9981"), ("record 4711", "4711"),
                       ("告警 33598892", "33598892"), ("update notable 4711 now", "4711"),
                       ("告警 33598892 未处理", "33598892")):
        assert ec.identifiers(text) == [want], text


def test_a_marked_label_is_an_id_whatever_follows():
    for text, want in (("alert id 4711 events", "4711"), ("ticket #9981 times out", "9981"),
                       ("告警编号 12345 条", "12345"), ("record: 500 bytes", "500"), ("case no. 2026 rows", "2026")):
        assert ec.identifiers(text) == [want], text
    assert ec.identifiers("record 500 bytes") == []


def test_article_before_a_bare_label_tolerates_any_whitespace():
    for text in ("a  notable 1500 failed logins", "a\nrecord 12000 login attempts", "An\tnotable 4711 later",
                 "A notable event 1500 more", "a\r\nrecord 9981"):
        assert ec.identifiers(text) == [], repr(text)
    for text, want in (("a notable id 4711", "4711"), ("a ticket #9981", "9981"), ("a record: 4711", "4711"),
                       ("a notable no. 4711", "4711"), ("via notable 4711", "4711"), ("a case 12345", "12345"),
                       ("Escalate a ticket 9981 now", "9981"), ("an incident 4711", "4711"),
                       ("A\n\tticket 9981", "9981"), ("A notable event ID 33598892", "33598892"),
                       ("a notable event: 4711", "4711"), ("a notable event #4711", "4711"),
                       ("a notable event number 4711", "4711"), ("a notable event_id=4711", "4711")):
        assert ec.identifiers(text) == [want], text
