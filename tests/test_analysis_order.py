# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""2.0.17-rc5: the 分析记录 list (and every other "newest first" KV read) came
back in storage order — splunkd ignores `sort=-field`; its syntax is
`field:-1` (measured on rst-splunk-10, 2026-10-12)."""
from __future__ import annotations

import json
import os
import random
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(_ROOT, "bin"), os.path.join(_ROOT, "bin", "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import copilot_analysis  # noqa: E402
import copilot_kvstore  # noqa: E402
from copilot_kvstore import kv_sort  # noqa: E402


def test_kv_sort_translates_minus_prefix_to_splunk_syntax():
    assert kv_sort("-created_at") == "created_at:-1"
    assert kv_sort("+ts") == "ts:1"
    assert kv_sort("-ts, name") == "ts:-1,name:1"
    assert kv_sort("created_at:-1") == "created_at:-1"   # already native: untouched
    assert kv_sort("next_attempt_at") == "next_attempt_at:1"   # bare -> explicit ascending
    assert kv_sort(None) is None and kv_sort("") == ""


def _capture_rest(monkeypatch, module, rows=()):
    seen = []

    def simple(url, sessionKey=None, method="GET", getargs=None, **kw):
        seen.append(dict(getargs or {}))
        return {}, json.dumps(list(rows))

    monkeypatch.setattr(module.rest, "simpleRequest", simple)
    return seen


def test_every_kv_read_path_sends_native_sort(monkeypatch):
    import copilot_conversations
    import copilot_triage_results

    seen = _capture_rest(monkeypatch, copilot_kvstore)
    copilot_kvstore.KVStore("sk").query("c", sort="-created_at", limit=5)
    assert seen[-1]["sort"] == "created_at:-1"

    seen = _capture_rest(monkeypatch, copilot_conversations)
    copilot_conversations._query("sk", {"user": "a"}, sort="-ts", limit=3)
    assert seen[-1]["sort"] == "ts:-1"

    seen = _capture_rest(monkeypatch, copilot_triage_results)
    copilot_triage_results.list_runs("sk", limit=3)
    assert [g["sort"] for g in seen if "sort" in g] == ["ts:-1"], seen


class _ShuffledKV:
    """A KV that ignores `sort` (what splunkd did with `-created_at`)."""

    def __init__(self, rows):
        self.rows = rows
        self.sorts = []

    def query(self, coll, query=None, sort=None, limit=None):
        self.sorts.append(sort)
        rows = [dict(r) for r in self.rows if r["created_at"] >= query["created_at"]["$gte"]]
        random.Random(7).shuffle(rows)
        return rows[:limit]


def _rows(now):
    # Two share a timestamp: _key breaks the tie, deterministically.
    times = [now - 3 * 86400, now - 60, now - 5 * 86400, now - 120, now - 60, now - 10]
    return [{"_key": f"k{i}", "id": f"k{i}", "kind": "investigation", "created_at": t,
             "title": f"t{i}", "summary": "", "severity": "info", "subject": "{}"}
            for i, t in enumerate(times)]


def test_list_is_newest_first_whatever_order_kv_returns(monkeypatch):
    import time
    now = time.time()
    kv = _ShuffledKV(_rows(now))
    out = copilot_analysis.list_records(kv, limit=50)
    keys = [r["id"] for r in out["records"]]
    assert keys == ["k5", "k4", "k1", "k3", "k0", "k2"]   # k4/k1 tie -> _key desc
    assert out["total"] == 6
    assert kv.sorts == ["-created_at"]                    # KVStore turns it into created_at:-1


def test_limit_and_before_paging_walk_newest_to_oldest():
    import time
    now = time.time()
    rows = [r for r in _rows(now) if r["_key"] != "k1"]   # distinct timestamps (float clock)
    kv = _ShuffledKV(rows)
    pages, before = [], None
    while True:
        page = copilot_analysis.list_records(kv, limit=2, before=before)["records"]
        if not page:
            break
        pages.append([r["id"] for r in page])
        before = page[-1]["created_at"]
    assert pages == [["k5", "k4"], ["k3", "k0"], ["k2"]]


def _page_all(kv, use_key=True):
    pages, before, key = [], None, None
    while True:
        page = copilot_analysis.list_records(kv, limit=2, before=before,
                                             before_key=key if use_key else None)["records"]
        if not page:
            break
        pages.append([r["id"] for r in page])
        before, key = page[-1]["created_at"], page[-1]["id"]
    return pages


def test_identical_timestamps_across_a_page_boundary_are_both_returned():
    import time
    now = time.time()
    kv = _ShuffledKV(_rows(now))  # k4 and k1 share created_at; limit=2 puts them on a boundary
    assert _page_all(kv) == [["k5", "k4"], ["k1", "k3"], ["k0", "k2"]]
    # The old created_at-only cursor still works (k1 is the case it could lose).
    assert [k for p in _page_all(kv, use_key=False) for k in p] == ["k5", "k4", "k3", "k0", "k2"]


def test_handler_passes_before_key_only_with_before(monkeypatch):
    import types

    import copilot_analysis_handler as H
    seen = []
    monkeypatch.setattr(H.copilot_analysis, "list_records",
                        lambda kv, **kw: seen.append(kw) or {"records": [], "total": 0})
    monkeypatch.setattr(H, "KVStore", lambda sk: None)
    h = object.__new__(H.CopilotAnalysisHandler)
    monkeypatch.setattr(H.CopilotAnalysisHandler, "getSessionKey", lambda self: "sk", raising=False)

    class Res:
        def append(self, k, v):
            pass

    for data, want in (({"before": ["1790000000.5"], "before_key": ["abc"]}, (1790000000.5, "abc")),
                       ({"before": ["1790000000.5"]}, (1790000000.5, None)),
                       ({"before_key": ["abc"]}, (None, None))):
        h.callerArgs = types.SimpleNamespace(data=data)
        h.handleList({"result": Res()})
        assert (seen[-1]["before"], seen[-1]["before_key"]) == want, data


def test_report_and_baseline_page_agree_on_the_latest_run():
    import copilot_baseline_store as bs
    import copilot_report_agg as agg

    class KV:
        def query(self, coll, query=None, sort=None, limit=None):
            if coll == bs.RUNS_COLL:
                # As KV now really sorts (missing field last on descending), but an
                # old run without finished_at listed first must not win either way.
                return [{"run_id": "old", "run_at": "x"},
                        {"run_id": "new", "finished_at": "2026-10-12T01:00:00Z"},
                        {"run_id": "mid", "finished_at": "2026-10-11T01:00:00Z"}]
            return [{"run_id": query["run_id"], "verdict": "pass"}]

    assert bs.latest_run(KV())["run_id"] == "new"
    assert agg.baseline_compliance(KV())["pass_rate"] == 100.0
    seen = []

    class Spy(KV):
        def query(self, coll, query=None, sort=None, limit=None):
            seen.append((coll, query))
            return super().query(coll, query, sort, limit)

    agg.baseline_compliance(Spy())
    assert seen[-1] == ("copilot_baseline_results", {"run_id": "new"})


def test_latest_run_compares_numeric_and_iso_finished_at_as_times():
    import copilot_baseline_store as bs

    def latest(runs):
        class KV:
            def query(self, coll, query=None, sort=None, limit=None):
                return [dict(r) for r in runs]
        return bs.latest_run(KV())["run_id"]

    iso_older = {"run_id": "iso", "finished_at": "2026-10-11T01:00:00Z"}
    missing = {"run_id": "none"}
    assert latest([iso_older, {"run_id": "num", "finished_at": 1792000000}, missing]) == "num"
    assert latest([missing, {"run_id": "num", "finished_at": "1792000000.5"}, iso_older]) == "num"
    assert latest([{"run_id": "num", "finished_at": 1759000000}, {"run_id": "iso", "finished_at":
                   "2026-10-12T09:00:00+08:00"}, {"run_id": "bad", "finished_at": "soon"}]) == "iso"
