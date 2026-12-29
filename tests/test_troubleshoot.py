# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""copilot_troubleshoot: the first broken step is the one named, and blindness is never "nothing there"."""
import re
import time

import pytest

import copilot_troubleshoot as T

NOW = time.time()
ROLE = {"srchIndexesAllowed": ["*"], "srchIndexesDefault": ["main"]}
ALERT = {"disabled": False, "is_scheduled": True, "cron_schedule": "*/5 * * * *", "alert_type": "number of events",
         "alert_comparator": "greater than", "alert_threshold": "0", "alert.track": True, "search": "index=a fail"}


def _rest(role=ROLE, index=None, saved=None):
    def rest(path):
        one = lambda c: {"entry": [{"content": c, "acl": {"app": "search"}}]}  # noqa: E731
        if "current-context" in path:
            return one({"roles": ["r"]})
        if "/authorization/roles/" in path:
            return one(role)
        if "/data/indexes/" in path and index is not None:
            return one(index)
        if "/saved/searches/" in path and saved is not None:
            return one(saved)
        raise RuntimeError("HTTP 404 Not Found")
    return rest


def _search(internal=True, arrival=None, found=(), runs=(), wide=0, **extra):
    def search(spl, earliest=None):
        search.seen.append(spl)
        if earliest:
            return [{"count": str(wide)}]
        if "where index=_internal earliest" in spl or "where index=_audit earliest" in spl:
            return [{"count": "9" if internal else "0"}]
        if "max(_indextime)" in spl:
            return [arrival] if arrival else [{"count": "0"}]
        if "by sourcetype host" in spl:
            return list(found)
        if "sourcetype=scheduler savedsearch_name" in spl:
            return list(runs)
        return next((v for k, v in extra.items() if k in spl), [])
    search.seen = []
    return search


def _by(rep):
    return {c["id"]: c for c in rep["checks"]}


def _event(age=60, offset=0):
    return {"count": "5", "last_index": str(NOW - age), "last_time": str(NOW - age + offset)}


@pytest.mark.parametrize("role,index,arrival,culprit,verdict", [
    ({"srchIndexesAllowed": ["web*"]}, {}, None, "permission", "fail"),
    ({**ROLE, "srchIndexesDisallowed": ["linux"]}, {}, None, "permission", "fail"),
    (ROLE, {"disabled": True}, None, "index", "fail"),
    (ROLE, None, None, "index", "fail"),            # unknown here and no events anywhere
    (ROLE, {}, None, "arrival", "fail"),
    (ROLE, {}, _event(age=7200), "arrival", "warn"),
    (ROLE, {}, _event(age=200000), "arrival", "fail"),
    (ROLE, {}, _event(offset=28800), "arrival", "fail"),
    (ROLE, {}, _event(offset=-28800), "arrival", "warn"),
])
def test_data_flow_names_the_first_broken_step(role, index, arrival, culprit, verdict):
    rep = T.run("data", {"index": "linux"}, _rest(role, index), _search(arrival=arrival))
    assert (rep["culprit"], rep["verdict"]) == (culprit, verdict), rep["conclusion"]


def test_index_defined_only_on_the_indexers_is_fine():
    rep = T.run("data", {"index": "linux"}, _rest(index=None), _search(arrival=_event()))
    assert _by(rep)["index"]["verdict"] == "ok" and rep["culprit"] == ""


def test_star_does_not_grant_internal_indexes():
    rep = T.run("data", {"index": "_audit"}, _rest(), _search(arrival=_event()))
    assert rep["culprit"] == "permission"


def test_wrong_sourcetype_lists_what_is_there():
    s = _search(found=[{"sourcetype": "linux_secure", "host": "w", "count": "3"}])
    rep = T.run("data", {"index": "linux", "sourcetype": "Linux_Secure"}, _rest(index={}), s)
    assert _by(rep)["arrival"]["detail"]["found_instead"][0]["sourcetype"] == "linux_secure"


def _alert(saved=None, **search):
    return T.run("alert", {"savedsearch": "A"}, _rest(saved={**ALERT, **(saved or {})}), _search(**search))


def _ok_runs(n=10, most=0, hits=0, sup=0):
    return {"status": "success", "count": str(n), "last": str(NOW), "most": str(most), "hits": str(hits), "suppressed": str(sup)}


def test_alert_flow():
    assert _alert({"disabled": "1"})["culprit"] == "definition"
    assert _alert({"is_scheduled": False})["culprit"] == "definition"
    assert _alert()["culprit"] == "runs"                                                   # never ran
    assert _alert(runs=[{"status": "skipped", "count": "9"}, _ok_runs(1, 1, 1)])["culprit"] == "runs"
    assert _alert(runs=[_ok_runs()])["culprit"] == "trigger"
    assert _alert({"alert_threshold": "5"}, runs=[_ok_runs(most=3, hits=4)])["culprit"] == "trigger"
    assert _alert({"alert_comparator": "less than"}, runs=[_ok_runs()])["culprit"] == ""   # zero results is what fires it
    assert _alert({"alert.suppress": "1"}, runs=[_ok_runs(most=3, hits=4, sup=3)])["culprit"] == "throttle"
    assert _alert({"alert.track": "0"}, runs=[_ok_runs(most=3, hits=4)])["culprit"] == "actions"
    assert _alert({"actions": "email"}, runs=[_ok_runs(most=3, hits=4)], sendemail=[{"count": "2", "sample": "refused"}])["culprit"] == "actions"
    assert _alert(runs=[_ok_runs(most=3, hits=4)])["verdict"] == "ok"


def test_alert_that_only_misses_its_window_says_so():
    rep = _alert(runs=[_ok_runs()], wide=7)
    assert _by(rep)["trigger"]["detail"]["results_last_24h"] == 7 and "24 小时有 7 条" in rep["conclusion"]
    # a search that writes is never run by us
    s = _search(runs=[_ok_runs()], wide=7)
    T.run("alert", {"savedsearch": "A"}, _rest(saved={**ALERT, "search": "index=a | outputlookup x"}), s)
    assert not any("outputlookup" in q for q in s.seen)


def test_no_access_to_internal_is_unknown_not_never_ran():
    rep = _alert(internal=False)
    assert _by(rep)["runs"]["verdict"] == "unknown" and rep["culprit"] == ""


def _patterns(spl):
    return [f["pattern"] for f in T.run("slow", {"spl": spl}, _rest(), _search())["checks"][0]["detail"].get("findings", [])]


def test_slow_patterns():
    assert _patterns("index=web status=500 | stats count") == []
    assert _patterns("status=500 | stats count") == ["no index"]
    assert _patterns("index IN (a, b) x") == []
    assert _patterns('index=* *fail* | join u [search index=b]') == ["index=*", "*xxx", "join"]
    assert _patterns('index=a "x | join y" | stats count') == []
    assert _patterns("index=a | search b=1") == ["late filter"]
    assert _patterns("| tstats count where index=a") == [] and _patterns("`macro` | stats count") == []


def test_a_fast_search_is_not_blamed_for_its_style():
    rest = _rest(saved={"search": "index=a | join u [search index=b]", "dispatch.earliest_time": "-1h"})
    for avg, want in (("0.2", ""), ("90", "history")):
        s = _search(**{"index=_audit action": [{"runs": "9", "avg_s": avg, "max_s": avg, "scan": "10", "events": "10"}]})
        assert T.run("slow", {"savedsearch": "S"}, rest, s)["culprit"] == want


def test_input_cannot_change_the_search():
    for flow, args in (("data", {}), ("data", {"index": "a OR index=b"}), ("data", {"index": "a", "host": "*"}),
                       ("alert", {}), ("alert", {"savedsearch": "a*"}), ("slow", {}), ("nope", {"index": "a"})):
        with pytest.raises(T.BadInput):
            T.run(flow, args, _rest(index={}, saved=ALERT), _search())
    s = _search()
    T.run("data", {"index": "a", "host": 'x" OR index=b "'}, _rest(index={}), s)
    assert all('host="x\\" OR index=b \\""' in q for q in s.seen if "host=" in q)


def test_english_report_has_no_chinese():
    runs = [
        T.run("data", {"index": "linux", "sourcetype": "s", "host": "h"}, _rest(index=i), _search(arrival=a), {}, "en")
        for i in ({}, None, {"disabled": 1}) for a in (None, _event(), _event(9000), _event(offset=9000), _event(offset=-9000))]
    runs += [T.run("alert", {"savedsearch": "A"}, _rest(saved={**ALERT, "alert.suppress": "1", **s}), _search(runs=r, wide=w), {}, "en")
             for s in ({}, {"alert.track": 0}, {"actions": "email"}, {"disabled": 1})
             for r in ([], [_ok_runs()], [_ok_runs(most=2, hits=2, sup=1), {"status": "skipped", "count": "4"}]) for w in (0, 3)]
    runs += [T.run("slow", {"spl": "*x | join a [b] | transaction c | map d | append [e]"}, _rest(), _search(internal=False), {}, "en")]
    for rep in runs:
        assert not re.search(r"[一-鿿，。：（）「」]", repr(rep)), rep


def test_a_sourcetype_alone_finds_its_index():
    s = _search(arrival=_event(age=200000), **{"by index | sort -count": [{"index": "linux", "count": "9"}]})
    rep = T.run("data", {"sourcetype": "linux_secure"}, _rest(index={}), s)
    assert rep["culprit"] == "arrival" and any('index=linux sourcetype="linux_secure"' in q for q in s.seen)
    assert T.run("data", {"sourcetype": "gone"}, _rest(index={}), _search())["culprit"] == "arrival"


def test_a_partial_name_works_when_it_fits_one_search():
    def rest(names):
        def get(path):
            if "/saved/searches?" in path:
                return {"entry": [{"name": n} for n in names]}
            if "/saved/searches/" in path and not path.endswith("/Brute%20Force%20Login"):
                raise RuntimeError("HTTP 404 Not Found")
            return {"entry": [{"name": "Brute Force Login", "content": ALERT, "acl": {"app": "search"}}]}
        return get
    s = _search()
    rep = T.run("alert", {"savedsearch": "brute force"}, rest(["Brute Force Login", "Other"]), s)
    assert rep["culprit"] == "runs" and any('"Brute Force Login"' in q for q in s.seen)  # searched by its real name
    rep = T.run("alert", {"savedsearch": "brute"}, rest(["Brute A", "Brute B"]), _search())
    assert rep["culprit"] == "definition"
    assert _by(rep)["definition"]["detail"]["similar"] == [{"name": "Brute A"}, {"name": "Brute B"}]


@pytest.mark.parametrize("target,ran", [
    ({"flow": "alert", "savedsearch": "A"}, {"savedsearch": "A"}),
    ({"flow": "data"}, {"index": "auth"}),       # the picked index fills in
    ({"flow": "data", "index": "a*"}, None),     # unusable target: the explanation is still shown
    ("alert", None),
])
def test_chat_answers_a_troubleshooting_question_with_the_report(monkeypatch, target, ran):
    import json
    import copilot_nl2spl_handler as H
    calls = []

    def live(sk, flow, args, conf, lang):
        if "*" in (args["index"] or ""):
            raise T.BadInput(args["index"])
        calls.append({k: v for k, v in args.items() if v})
        return {"flow": flow, "verdict": "fail", "culprit": "runs", "conclusion": "c", "checks": []}
    monkeypatch.setattr(H.copilot_troubleshoot, "run_live", live)
    monkeypatch.setattr(H, "get_masking_mode", lambda sk: "airgapped")
    monkeypatch.setattr(H, "load_llm_config", lambda sk: {"model": "x"})
    monkeypatch.setattr(H, "build_schema_context", lambda *a, **k: "")
    monkeypatch.setattr(H.copilot_bootstrap, "agentic_available", lambda: False)
    monkeypatch.setattr(H.copilot_kb, "retrieve", lambda *a, **k: [])
    monkeypatch.setattr(H.copilot_solutions, "similar", lambda *a, **k: [])
    monkeypatch.setattr(H, "audit_record", lambda *a, **k: None)
    saved = []
    monkeypatch.setattr(H.copilot_conversations, "save_turn", lambda sk, t, u, q, spl, c="": saved.append(spl))
    monkeypatch.setattr(H.copilot_router, "chat_json", lambda *a, **k: (
        {"spl": None, "explanation": "e", "confidence": "high", "troubleshoot": target}, "requests", None))
    h = H.CopilotNL2SPLHandler.__new__(H.CopilotNL2SPLHandler)
    h.getSessionKey, h.userName, h._enforce_rate_limit = (lambda: "sk"), "alice", (lambda: None)
    h._conf_stanza = lambda sk, stanza: {}
    h.callerArgs = type("A", (), {"data": {"natural_language": ["why"], "index_hint": ["auth"]}})()
    out = {}
    h.handleCreate({"result": type("R", (), {"append": lambda self, k, v: out.__setitem__(k, v)})()})
    assert calls == ([ran] if ran else []) and out["spl"] == ""
    assert (out["explanation"] == "e") is (ran is not None or target == "alert")  # an unusable name is asked for
    assert saved == ([""] if ran else [])
    assert out["refused"] == ("false" if ran else "true")
    assert (json.loads(out["troubleshoot"])["culprit"] == "runs") if ran else "troubleshoot" not in out


def test_no_rows_without_known_permission_is_not_missing_data():
    def rest(path):
        if "/authorization/" in path:
            raise RuntimeError("HTTP 403 Forbidden")
        return _rest(index={})(path)
    rep = T.run("data", {"index": "linux"}, rest, _search())
    assert (rep["verdict"], rep["culprit"]) == ("unknown", "") and _by(rep)["arrival"]["verdict"] == "unknown"
    rep = T.run("data", {"index": "linux"}, rest, _search(arrival=_event(age=200000)))
    assert rep["culprit"] == "arrival"  # what can be seen still counts


def test_a_star_filter_lifts_the_other_roles_filters():
    def run(*filters):
        def rest(path):
            if "current-context" in path:
                return {"entry": [{"content": {"roles": [str(i) for i in range(len(filters))]}}]}
            if "/authorization/roles/" in path:
                return {"entry": [{"content": {**ROLE, "srchFilter": filters[int(path[-1])]}}]}
            return _rest(index={})(path)
        return _by(T.run("data", {"index": "a"}, rest, _search(arrival=_event())))["permission"]["verdict"]
    assert run("host=x", "*") == "ok" and run("host=x", "") == "warn"


def test_trigger_only_judges_what_the_history_can_show():
    def verdict(saved, **runs):
        return _by(_alert(saved, runs=[_ok_runs(**runs)]))["trigger"]["verdict"]
    assert verdict({"alert_type": "always"}) == "ok"
    assert verdict({"alert_type": "custom", "alert_condition": "search count=0"}) == "unknown"
    assert verdict({"alert_type": "number of hosts", "alert_threshold": "5"}, most=3, hits=4) == "fail"
    assert verdict({"alert_type": "number of hosts", "alert_threshold": "5"}, most=9, hits=4) == "unknown"
    assert verdict({"alert_comparator": "equal to", "alert_threshold": "5"}, most=9, hits=4) == "unknown"
    assert verdict({"alert_comparator": "less than", "alert_threshold": "5"}, most=9, hits=4) == "ok"


def test_a_scheduled_report_is_not_blamed_for_having_no_actions():
    report = {"alert_type": "always", "alert.track": "0"}
    rep = _alert(report, runs=[{"status": "skipped", "count": "9"}, _ok_runs(1, 1, 1)])
    assert rep["culprit"] == "runs" and "actions" not in _by(rep)
    assert _alert(report, runs=[_ok_runs()])["culprit"] == "trigger"
    # mailing every run without tracking is an alert: a failing mail is the cause
    rep = _alert({**report, "actions": "email"}, runs=[_ok_runs(most=3, hits=4)], sendemail=[{"count": "2", "sample": "refused"}])
    assert rep["culprit"] == "actions" and _by(rep)["trigger"]["verdict"] == "ok"


def test_the_hint_search_never_runs_a_macro():
    s = _search(runs=[_ok_runs()], wide=7)
    T.run("alert", {"savedsearch": "A"}, _rest(saved={**ALERT, "search": "index=a `maybe_writes`"}), s)
    assert not any("maybe_writes" in q for q in s.seen)


def test_same_name_in_two_apps_picks_the_one_that_runs():
    def rest(path):
        if "/saved/searches/" in path:
            return {"entry": [{"name": "A", "content": {**ALERT, "disabled": True}, "acl": {"app": "old"}},
                              {"name": "A", "content": ALERT, "acl": {"app": "live"}}]}
        raise RuntimeError("HTTP 404 Not Found")
    d = _by(T.run("alert", {"savedsearch": "A"}, rest, _search()))["definition"]
    assert d["verdict"] == "ok" and (d["detail"]["app"], d["detail"]["same_name_in"]) == ("live", "old")


def test_one_box_takes_a_name_or_spl():
    def ids(text, saved=None):
        return [c["id"] for c in T.run("slow", {"savedsearch": text, "spl": text}, _rest(saved=saved), _search())["checks"]]
    assert "history" in ids("a=b report", ALERT)      # a real name wins over looking like SPL
    assert ids("index=a | stats count")[0] == "spl"
