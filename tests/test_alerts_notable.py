# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""P0-A: write a disposition back to ES notables via copilot_alerts op=notable_update.

Covers the pure body builder, the ES-present probe, the analyst/viewer gate
and the REST call shape (mocked splunk.rest) — the real ES `notable_update`
endpoint is exercised on a customer box, the stub in scripts/stub_notable_update.py
on the dev container.
"""
from __future__ import annotations

import json
import pytest
import splunk.entity as entity
import splunk.rest as rest

import copilot_audit
import copilot_alerts
import copilot_alerts_handler as H
from copilot_api_errors import ApiError
from ee_stub import set_license  # noqa: E402


def _wb():
    """The write-back is Enterprise (ee/es_writeback.py): skipped in the open-source tree."""
    return pytest.importorskip("ee.es_writeback")


def test_body_shape_and_validation():
    b = copilot_alerts.notable_update_body(["a", "b"], status="closed", urgency="High", comment="fp", owner="alice")
    assert b == {"ruleUIDs": ["a", "b"], "status": "5", "urgency": "high", "comment": "fp", "newOwner": "alice"}
    with pytest.raises(ValueError):
        copilot_alerts.notable_update_body([], status="closed")
    with pytest.raises(ValueError):
        copilot_alerts.notable_update_body(["a"] * (copilot_alerts.MAX_NOTABLE_BATCH + 1), status="new")
    with pytest.raises(ValueError):
        copilot_alerts.notable_update_body(["a"])  # nothing to update


class _Conf:
    def __init__(self):
        self.data = {}
    def append(self, k, v):
        self.data[k] = v


def _handler(monkeypatch, caps, *, es=True, args=None):
    monkeypatch.setattr(entity, "getEntities", lambda *a, **k: {"c": {"capabilities": list(caps), "roles": ["user"]}})
    monkeypatch.setattr(entity, "getEntity", lambda *a, **k: {"index": "notable"})
    calls = []

    def fake_request(path, sessionKey=None, method="GET", postargs=None, raiseAllErrors=True, **_):
        calls.append((method, path, postargs))
        if path.startswith(H._ES_APP_PATH.split("?")[0]):
            if es:
                return None, b'{"entry":[{"name":"SplunkEnterpriseSecuritySuite"}]}'
            raise RuntimeError("HTTP 404 Not Found")
        if path == copilot_alerts.NOTABLE_UPDATE_PATH:
            return None, b'{"success": true, "details": {"a": "updated"}}'
        raise RuntimeError("unexpected " + path)

    monkeypatch.setattr(rest, "simpleRequest", fake_request)
    h = H.CopilotAlertsHandler.__new__(H.CopilotAlertsHandler)
    h.getSessionKey = lambda: "sk"
    h.userName = "alice"
    h.callerArgs = type("A", (), {"data": {k: [v] for k, v in (args or {}).items()}})()
    set_license(monkeypatch, None)       # entitled; the gate itself is covered in tests/ee/test_license_gate.py
    return h, calls


@pytest.mark.needs_ee
def test_analyst_writes_back(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"},
                        args={"op": "notable_update", "event_ids": json.dumps(["e1@@notable@@time1", "e2@@notable@@time2"]),
                              "status": "resolved", "comment": "handled by copilot"})
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    assert conf["result"].data["ok"] == "true" and conf["result"].data["count"] == "2"
    post = [c for c in calls if c[0] == "POST"][0]
    assert post[1] == copilot_alerts.NOTABLE_UPDATE_PATH
    assert post[2] == {"ruleUIDs": ["e1@@notable@@time1", "e2@@notable@@time2"], "status": "4",
                       "comment": "handled by copilot"}


def test_viewer_is_refused_before_any_rest_call(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use"},
                        args={"op": "notable_update", "event_ids": '["e1"]', "status": "closed"})
    with pytest.raises(ApiError) as ei:
        h.handleCreate({"result": _Conf()})
    assert "forbidden" in str(ei.value)
    assert calls == []


@pytest.mark.needs_ee
def test_without_es_returns_es_not_installed(monkeypatch):
    h, _ = _handler(monkeypatch, {"copilot_use", "copilot_write"}, es=False,
                    args={"op": "notable_update", "event_ids": '["e1"]', "status": "closed"})
    with pytest.raises(ApiError) as ei:
        h.handleCreate({"result": _Conf()})
    assert "es_not_installed" in str(ei.value)


@pytest.mark.needs_ee
def test_stub_url_override_counts_as_installed(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"}, es=False,
                        args={"op": "notable_update", "event_ids": "e1,e2", "urgency": "low"})
    monkeypatch.setattr(entity, "getEntity",
                        lambda *a, **k: {"index": "notable", "notable_update_url": "http://127.0.0.1:18089/services/notable_update"})

    def fake_request(path, sessionKey=None, method="GET", postargs=None, raiseAllErrors=True, **_):
        calls.append((method, path, postargs))
        return None, b'{"success": true}'
    monkeypatch.setattr(rest, "simpleRequest", fake_request)
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    assert calls[0][1].startswith("http://127.0.0.1:18089") and calls[0][2]["urgency"] == "low"


def test_ingest_status_reports_es_flag(monkeypatch):
    h, _ = _handler(monkeypatch, {"copilot_use"}, es=False, args={"op": "ingest_status"})
    monkeypatch.setattr(H, "oneshot", lambda *a, **k: [])
    conf = {"result": _Conf()}
    h.handleList(conf)
    assert conf["result"].data["es_installed"] == "false"


# ---- ES 8: event_id is computed at search time, not stored ----------------
import copilot_toolguard  # noqa: E402
import copilot_triage  # noqa: E402

_ES_MEVAL = 'replace(_bkt, ".*~(.+)", "\\1")."@@".index."@@".md5(_time._raw)'


def test_alert_id_follows_es_get_event_id_meval():
    spl = copilot_alerts.list_spl("notable", limit=5, severity=None, rule=None, since=None, until=None, before=None)
    assert "coalesce(event_id, source_event_id, " in spl and _ES_MEVAL in spl
    assert copilot_toolguard.is_read_only(spl)[0]


def test_info_filter_matches_es_informational_urgency():
    spl = copilot_alerts.list_spl("notable", limit=5, severity="info", rule=None, since=None, until=None, before=None, es_live=True)
    assert '(severity="info" OR severity="informational" OR severity="unknown")' in spl


@pytest.mark.parametrize("aid,window", [
    # ES 8 row with source_event_id (finding id, carries its own time)
    ("ab05f0c2-654a-4cc7-82ca-f5850a35e613@@notable@@time1762739877", "earliest=1762739876 latest=1762739879"),
    # ES 8 row with neither event_id nor source_event_id: the _bkt/md5 form
    ("8F1D2C3B-AAAA-BBBB-CCCC-0123456789AB@@notable@@0cc175b9c0f1b6a831c399e269772661", "earliest=-90d latest=now"),
])
def test_get_spl_matches_es_ids_after_normalizing(aid, window):
    spl = copilot_alerts.get_spl("notable", aid)
    assert window in spl and spl.endswith(f'| where alert_id="{aid}"| head 1| fields *')
    assert "event_id=" not in spl.split("|", 1)[0]  # raw ES 8 notables have no event_id to filter on
    assert copilot_toolguard.is_read_only(spl)[0]


def test_legacy_cd_ids_still_resolve():
    assert '| where _cd="12:34"' in copilot_alerts.get_spl("notable", "12:34@1700000000.000")


def test_triage_prefers_source_event_id_over_cd():
    es8 = {"_cd": "0:58", "source_event_id": "u1@@notable@@time1791141789", "rule_name": "R", "src": "h"}
    assert copilot_triage._alert_id(es8) == "u1@@notable@@time1791141789"
    assert copilot_triage._alert_id({"_cd": "0:58", "rule_name": "R"}) == "0:58"


def _es_reply(monkeypatch, reply=None, exc=None):
    def fake_request(path, sessionKey=None, method="GET", postargs=None, raiseAllErrors=True, **_):
        if path.startswith(H._ES_APP_PATH.split("?")[0]):
            return None, b'{"entry":[{"name":"SplunkEnterpriseSecuritySuite"}]}'
        if exc:
            raise exc
        return None, json.dumps(reply).encode()
    monkeypatch.setattr(rest, "simpleRequest", fake_request)


_ARGS = {"op": "notable_update", "event_ids": '["a@@notable@@time1","b@@notable@@time2"]', "status": "closed"}


@pytest.mark.parametrize("reply,code,params", [
    ({"success": False, "failure_count": 2, "success_count": 0, "message": "Failure"}, "notable_update_none", {"failed": 2, "reason": "Failure"}),
    ({"success": False, "failure_count": 1}, "notable_update_none", {"failed": 1, "reason": "-"}),
    ({"success": True, "failure_count": 1, "success_count": 1, "message": "Partial failure"},
     "notable_update_partial", {"ok": 1, "failed": 1, "reason": "Partial failure"}),
])
@pytest.mark.needs_ee
def test_es_success_false_is_an_error_not_ok(monkeypatch, reply, code, params):
    h, _ = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args=_ARGS)
    _es_reply(monkeypatch, reply)
    with pytest.raises(ApiError) as ei:
        h.handleCreate({"result": _Conf()})
    assert ei.value.code == code and ei.value.params == params


@pytest.mark.needs_ee
def test_success_count_is_the_reported_count(monkeypatch):
    h, _ = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args=_ARGS)
    _es_reply(monkeypatch, {"success": True, "success_count": 2, "failure_count": 0})
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    assert conf["result"].data["ok"] == "true" and conf["result"].data["count"] == "2"


class _RestErr(Exception):
    def __init__(self, status, text):
        super().__init__(text)
        self.statusCode = status


@pytest.mark.parametrize("exc,code", [
    (_RestErr(403, "[HTTP 403] https://127.0.0.1:8089/services/notable_update; Forbidden"), "notable_update_forbidden"),
    (_RestErr(400, "[HTTP 400] https://127.0.0.1:8089/services/notable_update; "
                   "[{'type': 'ERROR', 'code': None, 'text': 'Invalid rule_id value.'}]"), "notable_id_invalid"),
    (RuntimeError("[HTTP 403] https://127.0.0.1:8089/services/notable_update; nope"), "notable_update_forbidden"),
])
@pytest.mark.needs_ee
def test_rest_failures_are_coded(monkeypatch, exc, code):
    h, _ = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args=_ARGS)
    _es_reply(monkeypatch, exc=exc)
    with pytest.raises(ApiError) as ei:
        h.handleCreate({"result": _Conf()})
    assert ei.value.code == code


@pytest.mark.needs_ee
def test_other_rest_failures_drop_the_mgmt_url(monkeypatch):
    h, _ = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args=_ARGS)
    _es_reply(monkeypatch, exc=_RestErr(500, "[HTTP 500] https://127.0.0.1:8089/services/notable_update; boom"))
    with pytest.raises(ApiError) as ei:
        h.handleCreate({"result": _Conf()})
    assert ei.value.code == "notable_update_failed"
    assert "127.0.0.1" not in ei.value.params["reason"] and "boom" in ei.value.params["reason"]


@pytest.mark.needs_ee
def test_disposition_is_passed_through(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args={**_ARGS, "disposition": "disposition:3"})
    h.handleCreate({"result": _Conf()})
    assert [c for c in calls if c[0] == "POST"][0][2]["disposition"] == "disposition:3"


def test_triage_fetch_computes_es8_event_id_before_stripping_bkt(monkeypatch):
    """ES 8 notable with neither event_id nor source_event_id: the fetch SPL must
    compute the guid@@index@@md5 id while _bkt is still there, else triage falls
    back to _cd and the ES write-back is rejected (400 Invalid rule_id)."""
    import copilot_triage_handler as T
    seen = {}

    def fake_oneshot(sk, spl, count=None, **_kw):
        seen["spl"] = spl
        return [{"_bkt": "notable~1~GUID", "_cd": "0:58", "event_id": "GUID@@notable@@abc", "rule_name": "R"}]
    monkeypatch.setattr(T, "oneshot", fake_oneshot)
    rows = object.__new__(T.CopilotTriageHandler)._fetch_alerts(None, "notable", None, 60, 10)
    spl = seen["spl"]
    assert (f'| eval event_id=coalesce(event_id, source_event_id, if(index="notable", {_ES_MEVAL}, null()))'
            in spl) and spl.endswith("| head 10 | fields *")
    assert copilot_toolguard.is_read_only(spl)[0]
    assert "_bkt" not in rows[0] and copilot_triage._alert_id(rows[0]) == "GUID@@notable@@abc"


def test_handler_accepts_disposition_arg():
    # splunkd rejects any POST field not in supportedArgs ("Argument ... is not
    # supported by this handler"), so the fp -> disposition write-back needs it listed.
    assert "disposition" in H._ARGS


@pytest.mark.needs_ee
def test_es_rejection_reason_is_shown(monkeypatch):
    # Real ES 8.7 reply to a disallowed status transition (captured on esv).
    h, _ = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args=_ARGS)
    _es_reply(monkeypatch, {"success_count": 0, "failure_count": 2, "success": False, "message": "Failure",
                            "details": {"Invalid data for model. Errors: [\"Failed to update status from "
                                        "'Closed' to 'Awaiting Customer' because the transition is not allowed.\"]": 2}})
    with pytest.raises(ApiError) as ei:
        h.handleCreate({"result": _Conf()})
    assert ei.value.code == "notable_update_none"
    assert ei.value.params["reason"] == ("Failed to update status from 'Closed' to 'Awaiting Customer' "
                                         "because the transition is not allowed.")


class _Resp:
    def __init__(self, status):
        self.status = status


def _es_http(monkeypatch, status, body):
    def fake_request(path, sessionKey=None, method="GET", postargs=None, raiseAllErrors=True, **_):
        if path.startswith(H._ES_APP_PATH.split("?")[0]):
            return None, b'{"entry":[{"name":"SplunkEnterpriseSecuritySuite"}]}'
        assert raiseAllErrors is False   # else splunk.rest drops ES's body
        return _Resp(status), body
    monkeypatch.setattr(rest, "simpleRequest", fake_request)


@pytest.mark.parametrize("status,body,code", [
    (400, b'"ValueError: Invalid rule_id value."', "notable_id_invalid"),   # real ES 8.7 body
    (500, b'"boom at https://127.0.0.1:8089/x"', "notable_update_failed"),
])
@pytest.mark.needs_ee
def test_non_raised_http_errors_read_es_body(monkeypatch, status, body, code):
    h, _ = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args=_ARGS)
    _es_http(monkeypatch, status, body)
    with pytest.raises(ApiError) as ei:
        h.handleCreate({"result": _Conf()})
    assert ei.value.code == code
    if code == "notable_update_failed":
        assert ei.value.params["reason"] == "boom at"


@pytest.mark.needs_ee
def test_every_arg_notable_update_reads_is_supported(monkeypatch):
    # The mock skips setup(), so a param missing from _ARGS (bug H: disposition)
    # passes here but splunkd rejects it. Record what the handler actually reads.
    h, _ = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args={**_ARGS, "disposition": "disposition:3"})
    read, orig = set(), h._arg
    h._arg = lambda key, default=None: (read.add(key), orig(key, default))[1]
    h.handleCreate({"result": _Conf()})
    assert read and read <= set(H._ARGS), read - set(H._ARGS)


@pytest.mark.needs_ee
def test_non_object_json_reply_does_not_crash(monkeypatch):
    h, _ = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args=_ARGS)
    _es_reply(monkeypatch, "ok")
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    assert conf["result"].data["count"] == "2"


# ---- ES current status / urgency + review-status list (WP3 items 1, 2) ----

@pytest.mark.parametrize("es,index,live", [(True, "notable", True), (False, "notable", False),
                                           (True, "main", False)])
def test_list_reads_es_current_status_only_with_es_on_notable(monkeypatch, es, index, live):
    h, _ = _handler(monkeypatch, {"copilot_use"}, es=es, args={"op": "list"})
    monkeypatch.setattr(entity, "getEntity", lambda *a, **k: {"index": index})
    seen = []
    monkeypatch.setattr(H, "oneshot", lambda sk, spl, count=0: seen.append(spl) or [
        {"alert_id": "a", "severity": "high", "status": "7", "status_label": "Awaiting Customer", "status_end": "0"}])
    conf = {"result": _Conf()}
    h.handleList(conf)
    assert (copilot_alerts.ES_LIVE in seen[0]) is live
    a = json.loads(conf["result"].data["alerts"])[0]
    assert a["severity"] == "high" and a["status_label"] == "Awaiting Customer" and a["status_end"] is False


def test_get_and_stats_also_read_es_current_status(monkeypatch):
    assert copilot_alerts.ES_LIVE in copilot_alerts.get_spl("notable", "u@@notable@@time1791141789", True)
    assert copilot_alerts.ES_LIVE in copilot_alerts.stats_spl("notable", rule=None, since=None, until=None, es_live=True)
    assert copilot_alerts.ES_LIVE not in copilot_alerts.stats_spl("notable", rule=None, since=None, until=None)


def test_triage_fetch_reads_es_current_urgency_after_head(monkeypatch):
    import copilot_triage_handler as T
    seen = {}
    monkeypatch.setattr(T, "oneshot", lambda sk, spl, count=None, **_kw: seen.setdefault("spl", spl) and [])
    monkeypatch.setattr(copilot_alerts, "es_app_installed", lambda sk: True)
    object.__new__(T.CopilotTriageHandler)._fetch_alerts(None, "notable", None, 60, 10)
    assert seen["spl"].endswith("| head 10 " + copilot_alerts.ES_LIVE.strip() + " | fields *")


def test_notable_statuses_from_es_then_defaults(monkeypatch):
    h, _ = _handler(monkeypatch, {"copilot_use"}, args={"op": "notable_statuses"})
    body = {"entry": [{"name": "1", "content": {"label": "New", "disabled": "0", "hidden": "0", "end": "0"}},
                      {"name": "7", "content": {"label": "Awaiting Customer", "disabled": "0", "hidden": "0", "end": "0"}}]}
    monkeypatch.setattr(rest, "simpleRequest", lambda path, **k: (None, json.dumps(body).encode()))
    conf = {"result": _Conf()}
    h.handleList(conf)
    assert conf["result"].data["fallback"] == "false"
    assert [s["id"] for s in json.loads(conf["result"].data["statuses"])] == ["1", "7"]

    def no_es(path, **k):
        raise RuntimeError("HTTP 404 Not Found")
    monkeypatch.setattr(rest, "simpleRequest", no_es)
    conf = {"result": _Conf()}
    h.handleList(conf)
    assert conf["result"].data["fallback"] == "true"
    assert json.loads(conf["result"].data["statuses"]) == copilot_alerts.DEFAULT_REVIEW_STATUSES


def test_triage_fetch_names_all_fields_so_search_time_kv_reaches_clustering(monkeypatch):
    """A non-ES summary index (key=value events, no indexed fields): a oneshot
    returns only _raw/_time/sourcetype/host, so 7 alerts clustered as one
    (sourcetype, host). The fetch must name the fields (`| fields *`)."""
    import copilot_schema
    import copilot_triage
    import copilot_triage_handler as T
    posted = {}

    def fake_request(path, postargs=None, **_kw):
        posted.update(postargs)
        return None, json.dumps({"results": []}).encode()
    monkeypatch.setattr(rest, "simpleRequest", fake_request)
    monkeypatch.setattr(T, "oneshot", copilot_schema.oneshot)
    object.__new__(T.CopilotTriageHandler)._fetch_alerts(None, "rst_wp_notable", None, 60, 10)
    # verbose / rf=* don't make a oneshot return search-time KV (measured on
    # 10.4.1, 0/8 rows); naming the fields in the SPL does (8/8).
    assert "adhoc_search_level" not in posted and "rf" not in posted
    assert posted["search"].rstrip().endswith("| fields *")

    # What `fields *` returns for the run's alerts: 7 distinct (signature, entity).
    base = {"sourcetype": "wp:alert", "host": "splunk-ent"}
    rows = [dict(base, signature=s, src=e) for s, e in [
        ("Brute Force Followed By Successful Login", "10.10.20.57"),
        ("Brute Force Followed By Successful Login", "91.240.118.66"),
        ("Excessive Firewall Denies", "45.142.212.10"),
        ("Excessive Firewall Denies", "91.240.118.66"),
        ("Large Outbound Transfer", "10.10.1.5"),
        ("User Logon Failures", "10.10.22.9"),
        ("Windows Account Brute Force", "10.10.20.11")]]
    assert len(copilot_triage.cluster_alerts(rows)) == 7
    assert len(copilot_triage.cluster_alerts([dict(base) for _ in rows])) == 1  # the fast-mode symptom


def test_oneshot_leaves_search_mode_to_splunk(monkeypatch):
    import copilot_schema
    posted = {}
    monkeypatch.setattr(rest, "simpleRequest",
                        lambda path, postargs=None, **_kw: (posted.update(postargs), b'{"results": []}'))
    copilot_schema.oneshot(None, "| makeresults")
    assert "adhoc_search_level" not in posted and "rf" not in posted


# ---- 2.0.18 #14: repeated write-back must not add a second identical note ----

_FP = {"op": "notable_update", "event_ids": '["a@@notable@@time1","b@@notable@@time2"]', "status": "closed",
       "disposition": "disposition:3", "comment": "False positive (Copilot triage)", "skip_unchanged": "1"}


def _es_state(monkeypatch, rows=None, exc=None):
    seen = []

    def fake_oneshot(sk, spl, count=0, timeout=None):
        assert 0 < timeout <= H.STATE_READ_TIMEOUT
        seen.append(spl)
        if exc:
            raise exc
        return rows or []
    monkeypatch.setattr(H, "oneshot", fake_oneshot)
    return seen


def _posts(calls):
    return [c for c in calls if c[0] == "POST" and c[1] == copilot_alerts.NOTABLE_UPDATE_PATH]


@pytest.mark.needs_ee
def test_skip_unchanged_leaves_out_ids_es_already_has(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args=_FP)
    seen = _es_state(monkeypatch, [
        {"event_id": "a@@notable@@time1", "status": "5", "disposition": "disposition:3"},
        {"event_id": "b@@notable@@time2", "status": "1", "disposition": "disposition:6"}])
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    assert "earliest=0 latest=4" in seen[0] and "`get_current_status`" in seen[0]
    assert _posts(calls)[0][2]["ruleUIDs"] == ["b@@notable@@time2"]
    assert conf["result"].data["count"] == "1" and conf["result"].data["unchanged"] == "1"


@pytest.mark.needs_ee
def test_skip_unchanged_all_same_sends_nothing(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args=_FP)
    _es_state(monkeypatch, [{"event_id": i, "status": "5", "disposition": "disposition:3"}
                            for i in ("a@@notable@@time1", "b@@notable@@time2")])
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    assert _posts(calls) == []
    assert conf["result"].data == {"ok": "true", "count": "0", "unchanged": "2", "invalid": "0", "reopen_ids": "[]"}


@pytest.mark.needs_ee
def test_same_status_other_disposition_is_still_written(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args=_FP)
    _es_state(monkeypatch, [{"event_id": "a@@notable@@time1", "status": "5", "disposition": "disposition:1"}])
    h.handleCreate({"result": _Conf()})
    assert _posts(calls)[0][2]["ruleUIDs"] == ["a@@notable@@time1", "b@@notable@@time2"]


@pytest.mark.needs_ee
def test_state_read_failure_writes_everything(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args=_FP)
    _es_state(monkeypatch, exc=RuntimeError("search failed"))
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    assert len(_posts(calls)[0][2]["ruleUIDs"]) == 2 and conf["result"].data["unchanged"] == "0"


@pytest.mark.needs_ee
def test_without_skip_unchanged_no_state_read(monkeypatch):
    # The investigation dialog writes a fresh summary each time: no dedupe there.
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"},
                        args={k: v for k, v in _FP.items() if k != "skip_unchanged"})
    seen = _es_state(monkeypatch, [{"event_id": "a@@notable@@time1", "status": "5", "disposition": "disposition:3"}])
    h.handleCreate({"result": _Conf()})
    assert seen == [] and len(_posts(calls)[0][2]["ruleUIDs"]) == 2


@pytest.mark.needs_ee
def test_stub_endpoint_skips_state_read(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"}, es=False, args=_FP)
    monkeypatch.setattr(entity, "getEntity",
                        lambda *a, **k: {"index": "notable", "notable_update_url": "http://127.0.0.1:18089/services/notable_update"})

    def fake_request(path, sessionKey=None, method="GET", postargs=None, raiseAllErrors=True, **_):
        calls.append((method, path, postargs))
        return None, b'{"success": true}'
    monkeypatch.setattr(rest, "simpleRequest", fake_request)
    seen = _es_state(monkeypatch, [])
    h.handleCreate({"result": _Conf()})
    assert seen == [] and len(calls[0][2]["ruleUIDs"]) == 2


def test_viewer_with_skip_unchanged_still_refused_before_state_read(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use"}, args=_FP)
    seen = _es_state(monkeypatch, [])
    with pytest.raises(ApiError) as ei:
        h.handleCreate({"result": _Conf()})
    assert "forbidden" in str(ei.value) and calls == [] and seen == []


def test_unchanged_ids_needs_every_written_field_to_match():
    b = copilot_alerts.notable_update_body(["a"], status="in_progress", urgency="high", owner="Alice")
    row = {"event_id": "a", "status": "2", "urgency": "high", "owner": "alice"}
    assert copilot_alerts.unchanged_ids(b, [row]) == {"a"}
    assert copilot_alerts.unchanged_ids(b, [{**row, "urgency": "low"}]) == set()
    assert copilot_alerts.unchanged_ids(b, [{**row, "event_id": "other"}]) == set()
    assert copilot_alerts.unchanged_ids(copilot_alerts.notable_update_body(["a"], comment="note"), [row]) == set()


# ---- 2.0.18 #13: a triage run re-opened from the archive ----

def test_notable_states_reads_current_es_state(monkeypatch):
    ids = ["a@@notable@@time1", "b@@notable@@time2"]
    h, _ = _handler(monkeypatch, {"copilot_use"}, args={"op": "notable_states", "event_ids": json.dumps(ids)})
    seen = _es_state(monkeypatch, [{"event_id": "a@@notable@@time1", "status": "5", "status_label": "Closed",
                                    "status_end": "1", "disposition": "disposition:3",
                                    "disposition_label": "False Positive - Incorrect Analytic Logic"}])
    conf = {"result": _Conf()}
    h.handleList(conf)
    assert "`get_current_status`" in seen[0] and conf["result"].data["es"] == "true"
    assert json.loads(conf["result"].data["states"]) == [{
        "event_id": "a@@notable@@time1", "status": "5", "status_label": "Closed", "status_end": True,
        "disposition": "disposition:3", "disposition_label": "False Positive - Incorrect Analytic Logic"}]


def test_notable_states_without_es_reads_nothing(monkeypatch):
    h, _ = _handler(monkeypatch, {"copilot_use"}, es=False,
                    args={"op": "notable_states", "event_ids": '["a@@notable@@time1"]'})
    seen = _es_state(monkeypatch, [])
    conf = {"result": _Conf()}
    h.handleList(conf)
    assert seen == [] and conf["result"].data == {"es": "false", "states": "[]"}


@pytest.mark.parametrize("ids", ["[]", json.dumps(["x"] * (copilot_alerts.MAX_NOTABLE_BATCH + 1))])
def test_notable_states_id_count_is_bounded(monkeypatch, ids):
    import splunk.admin as admin
    h, _ = _handler(monkeypatch, {"copilot_use"}, args={"op": "notable_states", "event_ids": ids})
    with pytest.raises(admin.ArgValidationException):
        h.handleList({"result": _Conf()})


@pytest.mark.parametrize("extra,audited", [
    ({"origin": "archive", "analysis_id": "rec_1-a"}, {"origin": "archive", "analysis_id": "rec_1-a"}),
    ({"origin": "archive", "analysis_id": "bad id;"}, {"origin": "archive"}),
    ({"origin": "elsewhere", "analysis_id": "rec1"}, {}),
    ({}, {}),
])
@pytest.mark.needs_ee
def test_archive_origin_goes_to_the_audit_row_only(monkeypatch, extra, audited):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args={**_ARGS, **extra})
    rows = []
    monkeypatch.setattr(copilot_audit, "record", lambda op, user, **f: rows.append(f))
    h.handleCreate({"result": _Conf()})
    assert {k: rows[0][k] for k in ("origin", "analysis_id") if k in rows[0]} == audited
    post = _posts(calls)[0][2]
    assert "origin" not in post and "analysis_id" not in post


@pytest.mark.needs_ee
def test_archive_origin_is_audited_when_nothing_changed(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"},
                        args={**_FP, "origin": "archive", "analysis_id": "rec1"})
    _es_state(monkeypatch, [{"event_id": i, "status": "5", "disposition": "disposition:3"}
                            for i in ("a@@notable@@time1", "b@@notable@@time2")])
    rows = []
    monkeypatch.setattr(copilot_audit, "record", lambda op, user, **f: rows.append(f))
    h.handleCreate({"result": _Conf()})
    assert _posts(calls) == [] and rows[0]["origin"] == "archive" and rows[0]["analysis_id"] == "rec1"


@pytest.mark.parametrize("conf,es,stub", [
    ({"index": "notable"}, True, "false"),
    ({"index": "notable", "notable_update_url": "http://127.0.0.1:18089/services/notable_update"}, False, "true"),
])
def test_ingest_status_says_when_write_back_goes_to_a_stub(monkeypatch, conf, es, stub):
    # The triage page lets any id format through to a stub; real ES takes notable ids only.
    h, _ = _handler(monkeypatch, {"copilot_use"}, es=es, args={"op": "ingest_status"})
    monkeypatch.setattr(entity, "getEntity", lambda *a, **k: conf)
    monkeypatch.setattr(H, "oneshot", lambda *a, **k: [])
    out = {"result": _Conf()}
    h.handleList(out)
    assert out["result"].data["notable_stub"] == stub and out["result"].data["es_installed"] == "true"



# ---- review fixes: id validation, split state windows, read timeout ----

@pytest.mark.parametrize("ids", ['["e1"]', '["0:58@1700000000.000","plain"]'])
@pytest.mark.needs_ee
def test_real_es_sends_nothing_when_no_id_is_an_es_id(monkeypatch, ids):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"},
                        args={"op": "notable_update", "event_ids": ids, "status": "closed"})
    with pytest.raises(ApiError) as ei:
        h.handleCreate({"result": _Conf()})
    assert ei.value.code == "notable_ids_not_es" and ei.value.params == {"n": len(json.loads(ids))}
    assert _posts(calls) == []


@pytest.mark.needs_ee
def test_real_es_writes_the_es_ids_and_reports_the_others(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"},
                        args={"op": "notable_update", "event_ids": '["a@@notable@@time1","plain","0:58@1"]',
                              "status": "closed"})
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    assert _posts(calls)[0][2]["ruleUIDs"] == ["a@@notable@@time1"]
    assert conf["result"].data["count"] == "1" and conf["result"].data["invalid"] == "2"


@pytest.mark.needs_ee
def test_stub_still_takes_any_id_format(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"}, es=False,
                        args={"op": "notable_update", "event_ids": '["0:58@1700000000.000"]', "status": "closed"})
    monkeypatch.setattr(entity, "getEntity",
                        lambda *a, **k: {"index": "notable", "notable_update_url": "http://127.0.0.1:18089/services/notable_update"})
    monkeypatch.setattr(rest, "simpleRequest", lambda path, **k: calls.append(("POST", path, k.get("postargs"))) or (None, b'{"success": true}'))
    h.handleCreate({"result": _Conf()})
    assert calls[-1][2]["ruleUIDs"] == ["0:58@1700000000.000"]


@pytest.mark.parametrize("op", ["notable_update", "notable_states"])
@pytest.mark.needs_ee
def test_backtick_ids_are_rejected(monkeypatch, op):
    import splunk.admin as admin
    args = {"op": op, "event_ids": json.dumps(["a@@notable@@time1", "x`get_urgency`@@notable@@time2"]), "status": "closed"}
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args=args)
    seen = _es_state(monkeypatch, [])
    with pytest.raises(admin.ArgValidationException):
        (h.handleCreate if op == "notable_update" else h.handleList)({"result": _Conf()})
    assert seen == [] and _posts(calls) == []


def test_state_read_splits_timed_ids_from_md5_ids(monkeypatch):
    ids = ["a@@notable@@time100", "b@@notable@@time101", "c@@notable@@time500", "g@@notable@@d41d8cd9"]
    h, _ = _handler(monkeypatch, {"copilot_use"}, args={"op": "notable_states", "event_ids": json.dumps(ids)})
    seen = _es_state(monkeypatch, [])
    h.handleList({"result": _Conf()})
    timed, other = seen
    assert "((earliest=99 latest=103) OR (earliest=499 latest=502))" in timed and "-90d" not in timed
    assert '"g@@notable@@d41d8cd9"' not in timed
    assert "earliest=-90d" in other and 'in(event_id, "g@@notable@@d41d8cd9")' in other


def test_a_timed_out_state_search_fails_open(monkeypatch):
    ids = ["a@@notable@@time100", "g@@notable@@d41d8cd9"]
    h, _ = _handler(monkeypatch, {"copilot_use"}, args={"op": "notable_states", "event_ids": json.dumps(ids)})

    def fake_oneshot(sk, spl, count=0, timeout=None):
        if "-90d" in spl:
            raise TimeoutError("timed out")
        return [{"event_id": "a@@notable@@time100", "status": "5"}]
    monkeypatch.setattr(H, "oneshot", fake_oneshot)
    conf = {"result": _Conf()}
    h.handleList(conf)
    assert [s["event_id"] for s in json.loads(conf["result"].data["states"])] == ["a@@notable@@time100"]



# ---- re-review: reopen guard, one deadline for the state read ----

_REOPEN = {"op": "notable_update", "event_ids": '["a@@notable@@time1","b@@notable@@time2"]',
           "status": "in_progress", "skip_unchanged": "1"}


@pytest.mark.needs_ee
def test_reopening_an_ended_notable_is_held_back_without_allow_reopen(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args=_REOPEN)
    _es_state(monkeypatch, [{"event_id": "a@@notable@@time1", "status": "5", "status_end": "1"},
                            {"event_id": "b@@notable@@time2", "status": "1", "status_end": "0"}])
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    assert _posts(calls)[0][2]["ruleUIDs"] == ["b@@notable@@time2"]
    assert json.loads(conf["result"].data["reopen_ids"]) == ["a@@notable@@time1"]


@pytest.mark.needs_ee
def test_allow_reopen_writes_them(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args={**_REOPEN, "allow_reopen": "1"})
    _es_state(monkeypatch, [{"event_id": "a@@notable@@time1", "status": "5", "status_end": "1"}])
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    assert len(_posts(calls)[0][2]["ruleUIDs"]) == 2 and conf["result"].data["reopen_ids"] == "[]"


@pytest.mark.needs_ee
def test_the_reopen_guard_covers_callers_without_skip_unchanged(monkeypatch):
    args = {k: v for k, v in _REOPEN.items() if k != "skip_unchanged"}
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args=args)
    _es_state(monkeypatch, [{"event_id": "a@@notable@@time1", "status": "4", "status_end": "1"},
                            {"event_id": "b@@notable@@time2", "status": "5", "status_end": "1"}])
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    assert _posts(calls) == [] and len(json.loads(conf["result"].data["reopen_ids"])) == 2


@pytest.mark.needs_ee
def test_a_failed_state_read_holds_back_a_reopen(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args=_REOPEN)
    _es_state(monkeypatch, exc=RuntimeError("search failed"))
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    assert _posts(calls) == [] and len(json.loads(conf["result"].data["reopen_ids"])) == 2


@pytest.mark.needs_ee
def test_an_end_target_needs_no_state_read_without_skip_unchanged(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"},
                        args={"op": "notable_update", "event_ids": '["a@@notable@@time1"]', "status": "resolved"})
    seen = _es_state(monkeypatch, [])
    h.handleCreate({"result": _Conf()})
    assert seen == [] and len(_posts(calls)) == 1


def test_a_custom_end_status_is_read_from_es(monkeypatch):
    h, _ = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args=_REOPEN)
    body = {"entry": [{"name": "7", "content": {"label": "Done", "end": "1"}},
                      {"name": "8", "content": {"label": "Waiting", "end": "0"}}]}
    monkeypatch.setattr(rest, "simpleRequest", lambda path, **k: (None, json.dumps(body).encode()))
    assert _wb()._is_end_status(h, "sk", "7") is True and _wb()._is_end_status(h, "sk", "8") is False
    assert _wb()._is_end_status(h, "sk", "5") is True and _wb()._is_end_status(h, "sk", "2") is False


def test_the_state_read_shares_one_deadline(monkeypatch):
    ids = ["a@@notable@@time100", "g@@notable@@d41d8cd9"]
    h, _ = _handler(monkeypatch, {"copilot_use"}, args={"op": "notable_states", "event_ids": json.dumps(ids)})
    clock = [1000.0]
    monkeypatch.setattr(H.time, "monotonic", lambda: clock[0])
    got = []

    def slow_oneshot(sk, spl, count=0, timeout=None):
        got.append(timeout)
        clock[0] += 15
        return []
    monkeypatch.setattr(H, "oneshot", slow_oneshot)
    rows, complete = h._read_states("sk", ids)
    assert got == [20, 5] and complete is True
    clock[0], got[:] = 1000.0, []

    def slower(sk, spl, count=0, timeout=None):
        got.append(timeout)
        clock[0] += 19.5
        return []
    monkeypatch.setattr(H, "oneshot", slower)
    assert h._read_states("sk", ids) == ([], False) and got == [20]


# ---- round 3: missing ids are held back; one budget for the whole check ----

@pytest.mark.needs_ee
def test_an_id_a_complete_read_did_not_return_is_held_back(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"}, args=_REOPEN)
    _es_state(monkeypatch, [{"event_id": "b@@notable@@time2", "status": "1", "status_end": "0"}])
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    assert _posts(calls)[0][2]["ruleUIDs"] == ["b@@notable@@time2"]
    assert json.loads(conf["result"].data["reopen_ids"]) == ["a@@notable@@time1"]


@pytest.mark.needs_ee
def test_the_pre_send_checks_share_one_budget(monkeypatch):
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"},
                        args={**_REOPEN, "status": "7", "event_ids": '["a@@notable@@time1"]'})
    clock = [0.0]
    monkeypatch.setattr(H.time, "monotonic", lambda: clock[0])
    seen = {}

    def fake_request(path, sessionKey=None, method="GET", postargs=None, raiseAllErrors=True, timeout=None):
        if path.startswith(H._ES_APP_PATH.split("?")[0]):
            seen["es_app"] = timeout
            clock[0] += 6
            return None, b'{"entry":[{"name":"SplunkEnterpriseSecuritySuite"}]}'
        if path == copilot_alerts.REVIEW_STATUSES_PATH:
            seen.setdefault("statuses", []).append(timeout)
            clock[0] += 4
            return None, json.dumps({"entry": [{"name": "7", "content": {"label": "Waiting", "end": "0"}}]}).encode()
        calls.append((method, path, postargs))
        return None, b'{"success": true}'
    monkeypatch.setattr(rest, "simpleRequest", fake_request)

    def fake_oneshot(sk, spl, count=0, timeout=None):
        seen["state"] = timeout
        return [{"event_id": "a@@notable@@time1", "status": "1", "status_end": "0"}]
    monkeypatch.setattr(H, "oneshot", fake_oneshot)
    h.handleCreate({"result": _Conf()})
    assert seen == {"es_app": 20, "statuses": [14], "state": 10}
    assert _wb()._is_end_status(h, "sk", "7") is False and seen["statuses"] == [14]   # read once per request


@pytest.mark.needs_ee
def test_a_reused_handler_rereads_custom_statuses_on_every_request(monkeypatch):
    # splunkd pools handler processes: the second request must see the admin's change.
    h, calls = _handler(monkeypatch, {"copilot_use", "copilot_write"},
                        args={**_REOPEN, "status": "7", "event_ids": '["a@@notable@@time1"]'})
    statuses = {"end": "0"}

    def fake_request(path, sessionKey=None, method="GET", postargs=None, raiseAllErrors=True, **_):
        if path.startswith(H._ES_APP_PATH.split("?")[0]):
            return None, b'{"entry":[{"name":"SplunkEnterpriseSecuritySuite"}]}'
        if path == copilot_alerts.REVIEW_STATUSES_PATH:
            return None, json.dumps({"entry": [{"name": "7", "content": {"label": "Done", **statuses}}]}).encode()
        calls.append((method, path, postargs))
        return None, b'{"success": true}'
    monkeypatch.setattr(rest, "simpleRequest", fake_request)
    _es_state(monkeypatch, [{"event_id": "a@@notable@@time1", "status": "5", "status_end": "1"}])

    first = {"result": _Conf()}
    h.handleCreate(first)        # 7 is not an end state: the closed notable is held back
    assert json.loads(first["result"].data["reopen_ids"]) == ["a@@notable@@time1"]
    statuses["end"] = "1"        # admin makes 7 an end state
    second = {"result": _Conf()}
    h.handleCreate(second)       # same handler instance: now no reopen
    assert second["result"].data["reopen_ids"] == "[]" and len(_posts(calls)) == 1
