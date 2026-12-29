# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""What the app gathers for an investigation before the model runs
(copilot_case_context): the entity's own logs, earlier conclusions, runbooks."""
from __future__ import annotations

import json
import os
import sys
import time

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(_ROOT, "bin"), os.path.join(_ROOT, "bin", "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import copilot_case_context as cc  # noqa: E402
import copilot_config  # noqa: E402
import copilot_toolguard as tg  # noqa: E402
from test_investigate_followup import ALERT, PRIOR, _stored, env  # noqa: E402,F401

DOC = {"src_ip": "203.0.113.10", "user": "CORP\\j.chen", "dest": "web01", "_time": "2026-10-28T10:00:00Z",
       "_raw": "the alert"}


@pytest.fixture(autouse=True)
def no_whitelist(monkeypatch):
    monkeypatch.setattr(copilot_config, "load_index_whitelist", lambda: "")


@pytest.mark.parametrize("doc,want", [
    (DOC, ["203.0.113.10", "j.chen"]),                                   # the server is not searched for
    ({"dest": "web01", "host": "sh1"}, ["web01", "sh1"]),                # only targets known
    ({"src": "10.0.0.5", "user": "root"}, ["10.0.0.5"]),                 # a common account adds noise
    ({"user": "root"}, ["root"]),                                        # ... unless it is all there is
    ({"src_ip": "127.0.0.1", "user": "unknown"}, []),
    ({"user": 'a" OR index=* OR "', "src_ip": "10.0.0.*"}, []),          # no quote or wildcard gets through
    ({"src_ip": ["10.0.0.1", "10.0.0.2"]}, ["10.0.0.1", "10.0.0.2"]),
    ("text", []),
])
def test_entities(doc, want):
    assert cc.entities(doc) == want


def test_nearby_search_is_bounded_read_only_and_in_the_window(monkeypatch):
    seen = []

    def search(spl):
        seen.append(spl)
        return [{"_time": "2026-10-28T10:05:00Z", "_raw": "later", "user": ""},
                {"_time": "2026-10-28T09:55:00Z", "_raw": "earlier"}, {"_time": "x", "_raw": "the alert"}]
    rows = cc.nearby_events("sk", DOC, search)
    assert [r["_raw"] for r in rows] == ["earlier", "later"]  # oldest first, the alert itself left out
    assert "user" not in rows[1]
    spl = seen[0]
    assert tg.is_read_only(spl)[0], tg.is_read_only(spl)
    assert 'earliest="1793179800" latest="1793183400"' in spl
    assert '("203.0.113.10" OR "j.chen")' in spl and "index=*" in spl


def test_failed_and_accepted_logins_are_sampled_apart():
    # Same punct: grouped by it alone, the one success hid among the failures (seen on a real Splunk).
    import re
    no, yes = re.findall(r'match\(_raw, "([^"]+)"\)', cc._OUTCOME)
    assert re.search(no, "Failed password for m.garcia") and not re.search(no, "Accepted password for m.garcia")
    assert re.search(yes, "Accepted password for m.garcia") and re.search(no, "Failed: success=0")


def test_nearby_search_stays_in_the_whitelist(monkeypatch):
    seen = []
    monkeypatch.setattr(copilot_config, "load_index_whitelist", lambda: "auth, fw")
    assert cc.nearby_events("sk", DOC, lambda s: seen.append(s) or []) == []
    assert not tg.disallowed_indexes(seen[0], {"auth", "fw"}) and not tg.unscoped_search(seen[0], {"auth", "fw"})
    for bad in (copilot_config.INDEX_WHITELIST_UNREADABLE, "a*b"):
        monkeypatch.setattr(copilot_config, "load_index_whitelist", lambda b=bad: b)
        assert cc.nearby_events("sk", DOC, lambda s: pytest.fail("searched")) is None


def test_nearby_none_when_it_cannot_search():
    def boom(_s):
        raise RuntimeError("down")
    assert cc.nearby_events("sk", DOC, boom) is None
    assert cc.nearby_events("sk", {"src_ip": "10.0.0.1"}, boom) is None  # no alert time


def test_clip_rows():
    rows = cc.clip_rows([{"_raw": "x" * 5000}] * 100)
    assert 5 < len(rows) < 100 and len(rows[0]["_raw"]) == cc.MAX_CELL + 1
    assert len(json.dumps(rows)) <= cc.MAX_CHARS * 1.1


class KV:
    def __init__(self, rows):
        self.rows = rows

    def query(self, *_a, **_k):
        return self.rows


def _case(i, asset, parent=None, alert="other"):
    return {"id": i, "parent_id": parent, "source_alert": alert, "created_at": time.time(),
            "payload": json.dumps({"summary": i, "affected_assets": [asset]})}


def test_past_cases_same_entity_newest_of_each_chain():
    ip, user = {"type": "ip", "id": "203.0.113.10"}, {"type": "user", "id": "CORP\\J.Chen"}
    kv = KV([_case("f1", ip, parent="r1"), _case("r1", ip), _case("u", user),
             _case("no", {"type": "ip", "id": "203.0.113.100"}), _case("same", ip, alert="THIS"),
             {"id": "bad", "payload": "{"}])
    assert [c["id"] for c in cc.past_cases(kv, DOC, "THIS")] == ["f1", "u"]
    assert cc.past_cases(None, DOC) == []


# ---- through the handler ------------------------------------------------------

@pytest.fixture
def gathered(env, monkeypatch):  # noqa: F811
    rows = [{"_time": "2026-10-28T10:01:00Z", "user": "m.garcia", "similar_events": "412",
             "_raw": "Failed password for m.garcia from 203.0.113.10"}]
    monkeypatch.setattr(cc, "enabled", lambda: True)
    monkeypatch.setattr(cc, "nearby_events", lambda sk, doc: cc.Nearby(rows))
    monkeypatch.setattr(cc, "past_cases", lambda kv, doc, alert=None: [
        {"id": "old", "created_at": 1793000000, "payload": PRIOR},
        {"id": "unmaskable", "created_at": 1793000000, "payload": {"summary": "secret-name was here"}}])
    monkeypatch.setattr(cc, "kb_hits", lambda *a: [{"title": "登录手册", "text": "先联系 j.chen", "meta": {}}])
    env["answer"] = {"summary": "ok", "affected_assets": [{"type": "user", "id": "m.garcia"}]}
    return env


def test_handler_hands_over_masked_material(gathered):
    out = json.loads(gathered["run"](alert=ALERT)["analysis"])
    user, system = gathered["user"], gathered["system"]
    for real in ("203.0.113.10", "j.chen", "m.garcia", "secret-name"):
        assert real not in user, real
    assert user.startswith("Reference materials:") and "登录手册" in user and "PRIOR-CASES" in user
    assert "412" in user and "similar_events" in system and "未经人工确认" in system
    assert (out["context_count"], out["rag_chunks_used"], out["past_cases_used"]) == (1, 1, 1)
    assert out["evidence_check"]["unverified"] == 0  # m.garcia is backed by the gathered log
    (_a, audit), = gathered["audit"]
    assert (audit["nearby_events"], audit["past_cases"], audit["kb_hits"]) == (1, 1, 1)


def test_handler_says_when_the_search_found_nothing(gathered, monkeypatch):
    monkeypatch.setattr(cc, "nearby_events", lambda sk, doc: cc.Nearby())
    out = json.loads(gathered["run"](alert=ALERT)["analysis"])
    assert out["context_count"] == 0 and "没有找到其他日志" in gathered["system"]


def test_callers_own_context_wins(gathered, monkeypatch):
    monkeypatch.setattr(cc, "nearby_events", lambda *a: pytest.fail("searched"))
    gathered["run"](alert=ALERT, context='[{"a": 1}]')
    assert "similar_events" not in gathered["system"]


def test_switch_off(gathered, monkeypatch):
    monkeypatch.setattr(cc, "enabled", lambda: False)
    for name in ("nearby_events", "past_cases", "kb_hits"):
        monkeypatch.setattr(cc, name, lambda *a: pytest.fail("gathered"))
    out = json.loads(gathered["run"](alert=ALERT)["analysis"])
    assert out["context_count"] == 0 and "past_cases_used" not in out


def test_followup_gets_logs_but_not_its_own_history(gathered, monkeypatch):
    monkeypatch.setattr(cc, "past_cases", lambda *a: pytest.fail("history"))
    gathered["store"]["rec-1"] = _stored()
    out = json.loads(gathered["run"](op="followup", analysis_id="rec-1", question="还有谁？")["analysis"])
    assert out["context_count"] == 1 and "412" in gathered["prompt_args"]["context"]


def test_events_told_apart_only_by_a_number_are_separate_kinds():
    # Windows 4624 / 4625 and HTTP 200 / 403 have the same punct and no outcome word:
    # one early success vanished behind 49 failures (seen on a real Splunk).
    spl = cc.nearby_spl(["203.0.113.9"], cc.copilot_time_anchor.parse_time("2026-12-01T00:00:00Z"), None)
    kind = spl.split("| eval _kind=")[1].split("| eventstats")[0]
    for field in ("EventCode", "status", "action"):
        assert f'coalesce(mvjoin({field}, ","), "")' in kind


def test_nearby_says_when_it_did_not_see_everything(monkeypatch):
    row = {"_time": "2026-10-28T10:05:00Z", "_raw": "x"}
    assert cc.nearby_events("sk", DOC, lambda s: [dict(row, scanned="12")]).partial is False
    capped = cc.nearby_events("sk", DOC, lambda s: [dict(row, scanned=str(cc.MAX_SCANNED))])
    assert capped.partial and "scanned" not in capped[0]
    monkeypatch.setattr(cc, "SEARCH_SECONDS", 0)  # Splunk finalized the search at max_time
    assert cc.nearby_events("sk", DOC, lambda s: [row]).partial
    for found in ([], [dict(row, _raw=DOC["_raw"])]):  # nothing, or only the alert itself
        assert cc.nearby_events("sk", DOC, lambda s, f=found: f) is None  # unfinished is not "nothing there"


def test_an_alert_time_without_a_zone_widens_the_window():
    seen = []
    rows = cc.nearby_events("sk", dict(DOC, _time="2026-10-28 10:00:00"), lambda s: seen.append(s) or [])
    slack = cc.copilot_time_anchor.NAIVE_SLACK
    want = cc.copilot_time_anchor.parse_time("2026-10-28 10:00:00") - cc.WINDOW - slack
    assert rows == [] and rows.zone_unknown
    assert f'earliest="{cc.copilot_time_anchor.bound(want)}"' in seen[0]


def test_handler_passes_the_search_limits_on(gathered, monkeypatch):
    rows = cc.Nearby([{"_raw": "x"}])
    rows.partial = rows.zone_unknown = True
    monkeypatch.setattr(cc, "nearby_events", lambda sk, doc: rows)
    gathered["run"](alert=ALERT)
    assert "没有查完" in gathered["system"] and "没有写时区" in gathered["system"]


def test_past_cases_counts_a_chain_of_followups_once():
    ip = {"type": "ip", "id": "203.0.113.10"}
    kv = KV([_case("f2", ip, parent="f1"), _case("f1", ip, parent="r1"), _case("r1", ip), _case("other", ip)])
    assert [c["id"] for c in cc.past_cases(kv, DOC)] == ["f2", "other"]
