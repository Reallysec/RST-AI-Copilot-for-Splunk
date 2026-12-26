# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Scheduled report push (Notifications page 推送排期): tick_report_push wires
the archived report to copilot_notify.dispatch_report — once per boundary, at
the configured local hour, only to bound targets, only when `reports` is
entitled — plus the [reports] language of the push cards and the
reports.language system setting."""

import json
import re
from datetime import datetime, timezone

import pytest

import copilot_channels as channels
import copilot_notify as notify
import copilot_reports as reports
import copilot_system_settings as sysconf
from copilot_coded import CodedValueError
from test_reports_lang import _archive
from ee_stub import set_entitled  # noqa: E402


def _tick_push(*args, **kwargs):
    """The scheduled push is Enterprise (ee/report_scheduler.py): a test that
    runs it is skipped in the open-source tree; the core tests here are not."""
    return pytest.importorskip("ee.report_scheduler").tick_push(*args, **kwargs)

NOW = datetime(2026, 10, 6, 2, 0, tzinfo=timezone.utc).timestamp()  # 10:00 Asia/Shanghai
TARGET = {"id": "t1", "name": "SOC", "channel": "webhook", "webhook_url": "https://hooks.example.com/x",
          "enabled": True, "periods": ["daily"]}


class KV:
    def __init__(self):
        self.d = {}

    def get(self, coll, key):
        v = self.d.get((coll, key))
        return dict(v) if v else None

    def insert_if_absent(self, coll, key, doc):
        if (coll, key) in self.d:
            return False
        self.d[(coll, key)] = {**doc, "_key": key}
        return True

    def upsert(self, coll, key, doc):
        self.d[(coll, key)] = {**doc, "_key": key}

    def delete(self, coll, key):
        self.d.pop((coll, key), None)

    def rows(self, coll):
        return [v for (c, _), v in self.d.items() if c == coll]

    def query(self, coll, query=None, limit=None, **_):
        (field, cond), = (query or {}).items()
        return [dict(v) for v in self.rows(coll) if field in v and v[field] <= cond["$lte"]][:limit]


@pytest.fixture
def kv(monkeypatch):
    set_entitled(monkeypatch, lambda sk, f: f == "scheduled_reports")
    monkeypatch.setattr(reports, "report_language", lambda sk: "zh")
    k = KV()
    k.upsert(notify.CONFIG_COLL, notify.CONFIG_KEY, {
        "schedule": {"periods": ["daily"], "hour": 9, "tz": "Asia/Shanghai"}, "targets": [dict(TARGET)]})
    k.upsert(reports.REPORTS_COLL, "daily-2026-10-06", _archive("zh"))
    return k


def _deliveries(kv):
    return kv.rows(notify.DELIVERIES_COLL)


def test_due_time_is_the_local_hour_inside_the_boundary():
    # Shanghai 09:00 = 01:00 UTC of the same UTC day
    assert notify.push_due_at("daily", NOW, 9, "Asia/Shanghai") == NOW - 3600
    # hour 0 UTC = the boundary start itself (never pushed into the next boundary)
    assert notify.push_due_at("daily", NOW, 0, "UTC") == NOW - 2 * 3600
    # weekly: Monday of the ISO week (2026-10-05), monthly: the 1st
    assert notify.push_due_at("weekly", NOW, 0, "UTC") == datetime(2026, 10, 5, tzinfo=timezone.utc).timestamp()
    assert notify.push_due_at("monthly", NOW, 0, "UTC") == datetime(2026, 10, 1, tzinfo=timezone.utc).timestamp()
    # unknown tz -> UTC
    assert notify.push_due_at("daily", NOW, 1, "Not/AZone") == NOW - 3600


def test_pushes_the_archive_once(kv):
    assert _tick_push(kv, "SK", now=NOW) == ["daily"]
    rows = _deliveries(kv)
    assert len(rows) == 1 and rows[0]["_key"] == "report:daily-2026-10-06:t1" and rows[0]["status"] == "queued"
    body = json.loads(rows[0]["body"])
    assert body["type"] == "report" and body["fields"]["周期"] == "过去 24 小时"
    # later ticks, and a manual regenerate of the same boundary, push nothing new
    assert _tick_push(kv, "SK", now=NOW + 300) == []
    kv.upsert(reports.REPORTS_COLL, "daily-2026-10-06", _archive("zh"))
    assert _tick_push(kv, "SK", now=NOW + 600) == []
    assert len(_deliveries(kv)) == 1


def test_not_before_the_configured_hour(kv):
    assert _tick_push(kv, "SK", now=NOW - 2 * 3600 + 60) == []  # 08:01 Shanghai
    assert _deliveries(kv) == []


def test_no_push_without_a_bound_target_or_schedule(kv, monkeypatch):
    called = []
    set_entitled(monkeypatch, lambda sk, f: called.append(f) or True)
    cfg = kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)
    kv.upsert(notify.CONFIG_COLL, notify.CONFIG_KEY, {**cfg, "targets": [{**TARGET, "periods": ["weekly"]}]})
    assert _tick_push(kv, "SK", now=NOW) == []
    kv.upsert(notify.CONFIG_COLL, notify.CONFIG_KEY, {**cfg, "schedule": {**cfg["schedule"], "periods": []}})
    assert _tick_push(kv, "SK", now=NOW) == []
    kv.upsert(notify.CONFIG_COLL, notify.CONFIG_KEY, {**cfg, "targets": [{**TARGET, "enabled": False}]})
    assert _tick_push(kv, "SK", now=NOW) == []
    assert _deliveries(kv) == [] and called == []  # no license probe when nothing would be sent


def test_not_entitled_pushes_nothing(kv, monkeypatch):
    set_entitled(monkeypatch, lambda sk, f: False)
    assert _tick_push(kv, "SK", now=NOW) == []
    assert _deliveries(kv) == []
    assert kv.rows(notify.LEASES_COLL) == []  # nothing claimed: pushes once the license allows it


def test_missing_or_pending_archive_waits(kv):
    kv.upsert(reports.REPORTS_COLL, "daily-2026-10-06", {"status": "pending"})
    assert _tick_push(kv, "SK", now=NOW) == []
    kv.delete(reports.REPORTS_COLL, "daily-2026-10-06")
    assert _tick_push(kv, "SK", now=NOW) == []
    kv.upsert(reports.REPORTS_COLL, "daily-2026-10-06", _archive("zh"))
    assert _tick_push(kv, "SK", now=NOW + 300) == ["daily"]


def test_failure_is_logged_backed_off_and_capped(kv, monkeypatch, caplog):
    calls = []

    def boom(*a, **k):
        calls.append(1)
        raise RuntimeError("render exploded")
    monkeypatch.setattr(notify, "dispatch_report", boom)
    t = NOW
    assert _tick_push(kv, "SK", now=t) == []
    assert "scheduled report push failed" in caplog.text
    claim = kv.get(notify.LEASES_COLL, "report-push:daily-2026-10-06")
    assert claim["status"] == "failed" and "render exploded" in claim["last_error"]
    for _ in range(5):  # every tick inside the back-off window: no retry
        t += 300
        _tick_push(kv, "SK", now=t)
    assert len(calls) == 1
    for _ in range(5):  # after each 30 min window one retry, at most 3 attempts in all
        t += pytest.importorskip("ee.report_scheduler")._PUSH_RETRY_S
        _tick_push(kv, "SK", now=t)
    assert len(calls) == pytest.importorskip("ee.report_scheduler")._PUSH_MAX_ATTEMPTS


def test_enqueue_kv_error_is_not_marked_done_and_retries(kv, monkeypatch):
    real = kv.insert_if_absent
    down = [True]

    def flaky(coll, key, doc):
        if coll == notify.DELIVERIES_COLL and down[0]:
            raise RuntimeError("kv restarting")
        return real(coll, key, doc)
    monkeypatch.setattr(kv, "insert_if_absent", flaky)
    assert _tick_push(kv, "SK", now=NOW) == []
    claim = kv.get(notify.LEASES_COLL, "report-push:daily-2026-10-06")
    assert claim["status"] == "failed" and "kv restarting" in claim["last_error"]
    assert _deliveries(kv) == []
    down[0] = False
    assert _tick_push(kv, "SK", now=NOW + pytest.importorskip("ee.report_scheduler")._PUSH_RETRY_S) == ["daily"]
    assert len(_deliveries(kv)) == 1
    assert kv.get(notify.LEASES_COLL, "report-push:daily-2026-10-06")["status"] == "done"


def test_old_push_claims_are_purged_and_dont_block_the_marker_sweep(kv):
    old = NOW - 41 * 86400
    for i in range(250):
        kv.upsert(notify.LEASES_COLL, f"report-push:daily-x{i}", {"status": "done", "claimed_at": old})
    rk = notify._reclaim_key("job", 1)
    kv.upsert(notify.LEASES_COLL, rk, {"ts": old})
    assert notify._sweep_reclaim_markers(kv, NOW) == 1  # push claims never reach the `ts` page
    assert _tick_push(kv, "SK", now=NOW) == ["daily"]
    keys = {r["_key"] for r in kv.rows(notify.LEASES_COLL)}
    assert len(keys) == 51 and "report-push:daily-2026-10-06" in keys  # 200 per tick, current claim kept
    _tick_push(kv, "SK", now=NOW + 300)
    assert {r["_key"] for r in kv.rows(notify.LEASES_COLL)} == {"report-push:daily-2026-10-06"}


def test_push_card_follows_reports_language(kv, monkeypatch):
    monkeypatch.setattr(reports, "report_language", lambda sk: "en")
    assert _tick_push(kv, "SK", now=NOW) == ["daily"]
    body = json.loads(_deliveries(kv)[0]["body"])
    # field names are a fixed machine contract (zh keys); values follow the language
    assert body["fields"]["周期"] == "last 24 hours" and "AI 调用" in body["fields"]
    assert body["title"].startswith("Security operations report")


@pytest.mark.parametrize("channel", ["dingtalk", "wecom", "slack", "teams", "email", "webhook", "feishu"])
def test_english_report_cards_have_no_chinese(channel):
    report = {"label": "last 24 hours", "start_at": "s", "end_at": "e", "license_status": "active",
              "summary": {"usage": {"total": 12, "success_rate": 0.9},
                          "triage": {"runs": 1, "total_alerts": 5, "total_clusters": 2, "likely_fp": 1}}}
    body = channels.render_report(channel, report, base_url="https://x/app", lang="en")
    if channel == "webhook":  # field NAMES stay zh in every language; only text is translated
        body = {**body, "fields": list(body["fields"].values())}
    out = json.dumps(body, ensure_ascii=False)
    assert not re.search(r"[一-鿿]", out), out
    zh = json.dumps(channels.render_report(channel, {**report, "label": "过去 24 小时"}, base_url="https://x/app"),
                    ensure_ascii=False)
    assert "过去 24 小时" in zh and re.search(r"巡检|周期", zh)


def test_reports_language_setting(monkeypatch):
    assert sysconf.KEYS["reports.language"] == ("reports", "language")
    assert sysconf.validate({"reports.language": " EN "}) == {"reports.language": "en"}
    assert sysconf.validate({"reports.language": "zh"}) == {"reports.language": "zh"}
    for bad in ("fr", "", "zh-CN"):
        with pytest.raises(CodedValueError) as ei:
            sysconf.validate({"reports.language": bad})
        assert ei.value.code == "settings_report_lang_invalid"


def _reports_handler(monkeypatch, args, store):
    import copilot_reports_handler as H

    class _KV:
        def __init__(self, sk):
            pass

        def upsert(self, coll, key, doc):
            store[key] = doc

        def get(self, coll, key):
            return store.get(key)

    monkeypatch.setattr(H, "KVStore", _KV)
    h = H.CopilotReportsHandler.__new__(H.CopilotReportsHandler)
    h.getSessionKey = lambda: "sk"
    h.callerArgs = type("A", (), {"data": {k: [v] for k, v in args.items()}})()
    h._require_feature = lambda f: {}
    h._gate_op = lambda op, **k: None
    h._enforce_rate_limit = lambda: None
    return h


class _Conf:
    def __init__(self):
        self.data = {}

    def append(self, k, v):
        self.data[k] = v


def test_generate_returns_archive_id_and_get_rerenders_it(monkeypatch):
    """Reports page language switch: a preset report comes back with its archive
    id, and op=get&lang= re-renders that archive without new searches."""
    doc = _archive("zh")
    report = {k: doc[k] for k in ("generated_at", "start_at", "end_at", "markdown", "summary", "activity",
                                  "lang", "license_status")}
    monkeypatch.setattr(reports, "generate", lambda *a, **k: {**report, "period": "daily", "label": "过去 24 小时"})
    store = {}
    conf = {"result": _Conf()}
    _reports_handler(monkeypatch, {"op": "generate", "period": "daily", "lang": "zh"}, store).handleCreate(conf)
    out = json.loads(conf["result"].data["report"])
    assert out["id"] in store and out["id"].startswith("daily-")

    conf = {"result": _Conf()}
    _reports_handler(monkeypatch, {"op": "get", "id": out["id"], "lang": "en"}, store).handleCreate(conf)
    got = json.loads(conf["result"].data["report"])
    assert got["lang"] == "en" and got["generated_at"] == out["generated_at"]
    assert got["markdown"].startswith("# Security operations report")

    # custom range: not archived, no id (the page offers "regenerate" instead)
    conf = {"result": _Conf()}
    _reports_handler(monkeypatch, {"op": "generate", "period": "daily", "start": "0"}, {}).handleCreate(conf)
    assert "id" not in json.loads(conf["result"].data["report"])
