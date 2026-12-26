# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""2.0.13 push follow-ups: catch-up of a missed scheduled report push, alert
cards in the notification language ([reports] language), and schedule tz
validation / UTC-fallback warning."""

import json
import logging
import re
from datetime import datetime, timezone

import pytest

import copilot_channels as channels
import copilot_notify as notify
import copilot_reports as reports
from copilot_coded import CodedValueError
from test_report_push import KV, NOW, TARGET, _deliveries
from test_reports_lang import _archive
from ee_stub import set_entitled  # noqa: E402


def _tick_push(*args, **kwargs):
    """The scheduled push is Enterprise (ee/report_scheduler.py): a test that
    runs it is skipped in the open-source tree; the core tests here are not."""
    return pytest.importorskip("ee.report_scheduler").tick_push(*args, **kwargs)


@pytest.fixture
def kv(monkeypatch):
    set_entitled(monkeypatch, lambda sk, f: f == "scheduled_reports")
    monkeypatch.setattr(reports, "report_language", lambda sk: "zh")
    k = KV()
    k.upsert(notify.CONFIG_COLL, notify.CONFIG_KEY, {
        "schedule": {"periods": ["daily"], "hour": 9, "tz": "Asia/Shanghai", "enabled_at": {"daily": 0}},
        "targets": [dict(TARGET)]})
    k.upsert(reports.REPORTS_COLL, "daily-2026-10-06", _archive("zh"))
    return k


PREV_DUE = NOW - 86400 - 3600         # 2026-10-05 09:00 Shanghai
NEXT_DAY_EARLY = NOW - 90 * 60        # 2026-10-06 00:30 UTC = 08:30 Shanghai, before today's due
CJK = re.compile(r"[一-鿿]")


def _prev_archive(kv):
    kv.upsert(reports.REPORTS_COLL, "daily-2026-10-05", {**_archive("zh"), "_key": "daily-2026-10-05"})


def _pushed_keys(kv):
    return sorted(r["_key"] for r in _deliveries(kv))


def test_missed_previous_boundary_is_caught_up_once(kv):
    _prev_archive(kv)  # splunkd was down from 10-05 09:00 until after midnight UTC
    assert _tick_push(kv, "SK", now=NEXT_DAY_EARLY) == ["daily"]
    assert _pushed_keys(kv) == ["report:daily-2026-10-05:t1"]
    assert _tick_push(kv, "SK", now=NEXT_DAY_EARLY + 300) == []
    # today's push still happens at its own hour, and the catch-up isn't repeated
    assert _tick_push(kv, "SK", now=NOW) == ["daily"]
    assert _pushed_keys(kv) == ["report:daily-2026-10-05:t1", "report:daily-2026-10-06:t1"]


def test_catch_up_and_current_in_one_tick(kv):
    _prev_archive(kv)  # a daily catch-up window closes exactly when today's push is due
    assert _tick_push(kv, "SK", now=PREV_DUE + 86400) == ["daily", "daily"]
    assert len(_deliveries(kv)) == 2


def test_already_pushed_previous_boundary_is_not_pushed_again(kv):
    _prev_archive(kv)
    assert _tick_push(kv, "SK", now=PREV_DUE + 60) == ["daily"]
    assert _tick_push(kv, "SK", now=NOW) == ["daily"]
    assert _pushed_keys(kv) == ["report:daily-2026-10-05:t1", "report:daily-2026-10-06:t1"]


def test_no_catch_up_older_than_one_period(kv):
    _prev_archive(kv)
    late = PREV_DUE + 86400 + 60  # more than a day after the missed due time
    assert _tick_push(kv, "SK", now=late) == ["daily"]
    assert _pushed_keys(kv) == ["report:daily-2026-10-06:t1"]


def test_no_catch_up_for_a_period_enabled_after_its_due_time(kv):
    _prev_archive(kv)
    cfg = kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)
    cfg["schedule"]["enabled_at"] = {"daily": PREV_DUE + 60}
    kv.upsert(notify.CONFIG_COLL, notify.CONFIG_KEY, cfg)
    assert _tick_push(kv, "SK", now=NEXT_DAY_EARLY) == []
    assert _deliveries(kv) == []


def test_pre_2013_schedule_without_enabled_at_counts_as_just_enabled(kv):
    _prev_archive(kv)
    cfg = kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)
    del cfg["schedule"]["enabled_at"]
    kv.upsert(notify.CONFIG_COLL, notify.CONFIG_KEY, cfg)
    # first tick after upgrade, today's push due: only today's report, no catch-up
    assert _tick_push(kv, "SK", now=PREV_DUE + 86400) == ["daily"]
    assert _pushed_keys(kv) == ["report:daily-2026-10-06:t1"]
    assert kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)["schedule"]["enabled_at"] == {"daily": PREV_DUE + 86400}


def test_no_catch_up_without_entitlement(kv, monkeypatch):
    _prev_archive(kv)
    set_entitled(monkeypatch, lambda sk, f: False)
    assert _tick_push(kv, "SK", now=NEXT_DAY_EARLY) == []
    assert _deliveries(kv) == []


def test_save_schedule_records_enabled_at_per_period(kv):
    cfg = kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)
    del cfg["schedule"]["enabled_at"]  # pre-2.0.13: unstamped period counts as enabled now
    kv.upsert(notify.CONFIG_COLL, notify.CONFIG_KEY, cfg)
    notify.save_schedule(kv, {"periods": ["daily"], "hour": 9, "tz": "UTC"}, now=100.0)
    assert kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)["schedule"]["enabled_at"] == {"daily": 100.0}
    notify.save_schedule(kv, {"periods": ["daily", "weekly"], "hour": 9, "tz": "UTC"}, now=200.0)
    assert kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)["schedule"]["enabled_at"] == {"daily": 100.0, "weekly": 200.0}
    notify.save_schedule(kv, {"periods": ["weekly"], "hour": 9, "tz": "UTC"}, now=300.0)
    notify.save_schedule(kv, {"periods": ["daily", "weekly"], "hour": 9, "tz": "UTC"}, now=400.0)
    assert kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)["schedule"]["enabled_at"] == {"daily": 400.0, "weekly": 200.0}


# --- timezone ----------------------------------------------------------------

def test_save_schedule_rejects_unknown_tz_when_runtime_has_tz_db(kv):
    if not notify._tz_database_available():
        pytest.skip("no tz database in this runtime")
    with pytest.raises(CodedValueError) as e:
        notify.save_schedule(kv, {"periods": ["daily"], "hour": 9, "tz": "Not/AZone"})
    assert e.value.code == "notify_tz_unknown"
    notify.save_schedule(kv, {"periods": ["daily"], "hour": 9, "tz": "Europe/Berlin"})
    assert kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)["schedule"]["tz"] == "Europe/Berlin"


def test_save_schedule_accepts_any_tz_without_tz_db(kv, monkeypatch, caplog):
    monkeypatch.setattr(notify, "_tz_database_available", lambda: False)
    import zoneinfo

    def no_db(name):
        raise zoneinfo.ZoneInfoNotFoundError(name)
    monkeypatch.setattr(zoneinfo, "ZoneInfo", no_db)
    with caplog.at_level(logging.WARNING):
        notify.save_schedule(kv, {"periods": ["daily"], "hour": 9, "tz": "Asia/Tokyo"})
    assert kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)["schedule"]["tz"] == "Asia/Tokyo"
    assert "no tz database" in caplog.text


def test_unresolvable_tz_falls_back_to_utc_and_warns_once(monkeypatch, caplog, tmp_path):
    monkeypatch.setenv("SPLUNK_HOME", str(tmp_path))
    monkeypatch.setattr(notify, "_TZ_WARNED", set())
    with caplog.at_level(logging.WARNING):
        for _ in range(3):
            assert notify.push_due_at("daily", NOW, 1, "Not/AZone") == NOW - 3600
    assert caplog.text.count("can't be resolved") == 1
    caplog.clear()
    assert notify.push_due_at("daily", NOW, 1, "UTC") == NOW - 3600
    assert caplog.text == ""


# --- alert cards follow the notification language -----------------------------

ALERT = {"severity": "high", "attack_intent": "brute force", "entity_field": "src_ip",
         "entity": "1.2.3.4", "count": "40", "recommendation": "block it", "rule_name": "SSH brute force"}
CHANNELS = ["dingtalk", "wecom", "slack", "teams", "email", "webhook", "feishu"]


def _human_text(body):
    """Card text only: generic-webhook field NAMES are a fixed machine contract."""
    if "fields" in body:
        body = {**body, "fields": list(body["fields"].values())}
    return json.dumps(body, ensure_ascii=False)


@pytest.mark.parametrize("channel", CHANNELS)
def test_english_alert_cards_have_no_chinese(channel):
    out = _human_text(channels.render_alert(channel, ALERT, base_url="https://x/app", lang="en"))
    assert not CJK.search(out), out
    bare = _human_text(channels.render_alert(channel, {"severity": "low"}, base_url="https://x/app", lang="en"))
    assert not CJK.search(bare) and "Security alert" in bare
    zh = json.dumps(channels.render_alert(channel, ALERT, base_url="https://x/app"), ensure_ascii=False)
    assert "实时告警" in zh and "严重度" in zh


def test_dispatch_alert_uses_reports_language(kv, monkeypatch):
    monkeypatch.setattr(reports, "report_language", lambda sk: "en")
    monkeypatch.setattr(notify, "_mask_alert", lambda sk, a: a)
    cfg = kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)
    cfg["targets"] = [{**TARGET, "alert_severity_threshold": "low"}]
    kv.upsert(notify.CONFIG_COLL, notify.CONFIG_KEY, cfg)
    assert notify.dispatch_alert(kv, "SK", ALERT, ref="r2") >= 1
    body = json.loads(next(r for r in _deliveries(kv) if r["kind"] == "alert")["body"])
    assert body["title"].startswith("Live alert") and "严重度" in body["fields"]
    assert not CJK.search(_human_text(body))


REPORT = {**_archive("zh"), "label": "daily", "license_status": "ok",
          "summary": {"usage": {"total": 3, "success_rate": 1.0},
                      "triage": {"runs": 1, "total_alerts": 5, "total_clusters": 2, "likely_fp": 1}}}


def test_webhook_field_names_identical_across_languages():
    for render, item in ((channels.render_alert, ALERT), (channels.render_report, REPORT)):
        zh = render("webhook", item, lang="zh")["fields"]
        en = render("webhook", item, lang="en")["fields"]
        assert list(en) == list(zh) and len(zh) >= 5
    assert list(channels.render_alert("webhook", ALERT, lang="en")["fields"]) == [
        "严重度", "攻击意图", "主体", "命中数", "建议"]
    assert list(channels.render_report("webhook", REPORT, lang="en")["fields"]) == [
        "周期", "区间", "AI 调用", "成功率", "告警分诊", "License"]


def test_due_time_constant_sanity():
    assert PREV_DUE == datetime(2026, 10, 5, 1, 0, tzinfo=timezone.utc).timestamp()


# --- 2.0.14 follow-ups --------------------------------------------------------

def _set_schedule(kv, **kw):
    cfg = kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)
    cfg["schedule"] = {**cfg["schedule"], **kw}
    kv.upsert(notify.CONFIG_COLL, notify.CONFIG_KEY, cfg)


def _bind(kv, monkeypatch, at, **target):
    monkeypatch.setattr(notify.time, "time", lambda: at)
    notify.upsert_target(kv, "SK", {**TARGET, **target})
    monkeypatch.undo()


def test_catch_up_counts_from_when_a_target_was_bound(kv, monkeypatch):
    # period enabled long ago with no target; the target is bound after the
    # previous boundary's push came due -> that boundary had nowhere to go
    _prev_archive(kv)
    cfg = kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)
    cfg["targets"] = []
    kv.upsert(notify.CONFIG_COLL, notify.CONFIG_KEY, cfg)
    _bind(kv, monkeypatch, PREV_DUE + 60, id="")
    assert kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)["schedule"]["enabled_at"] == {"daily": PREV_DUE + 60}
    assert _tick_push(kv, "SK", now=NEXT_DAY_EARLY) == []
    assert _deliveries(kv) == []


def test_enabling_a_disabled_target_restarts_enabled_at_but_editing_a_live_one_does_not(kv, monkeypatch):
    _bind(kv, monkeypatch, 500.0, name="renamed")  # already deliverable: unchanged
    assert kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)["schedule"]["enabled_at"] == {"daily": 0}
    _bind(kv, monkeypatch, 600.0, enabled=False)
    assert kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)["schedule"]["enabled_at"] == {"daily": 0}
    _bind(kv, monkeypatch, 700.0, enabled=True)
    assert kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)["schedule"]["enabled_at"] == {"daily": 700.0}


def test_binding_a_target_to_an_unscheduled_period_stamps_nothing(kv, monkeypatch):
    _bind(kv, monkeypatch, 800.0, periods=["daily", "weekly"])
    assert kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)["schedule"]["enabled_at"] == {"daily": 0}


@pytest.mark.parametrize("bad", ["garbage", ["daily"], 5, {"daily": "x"}, {"daily": None},
                                 {"daily": True}, {"daily": float("nan")}])
def test_invalid_enabled_at_counts_as_just_enabled(kv, bad):
    _prev_archive(kv)
    _set_schedule(kv, enabled_at=bad)
    assert _tick_push(kv, "SK", now=NEXT_DAY_EARLY) == []  # no catch-up, no crash
    assert _deliveries(kv) == []
    assert kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)["schedule"]["enabled_at"] == {"daily": NEXT_DAY_EARLY}


def test_save_schedule_tolerates_invalid_enabled_at(kv):
    _set_schedule(kv, enabled_at="garbage")
    notify.save_schedule(kv, {"periods": ["daily"], "hour": 9, "tz": "UTC"}, now=100.0)
    assert kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)["schedule"]["enabled_at"] == {"daily": 100.0}


def test_failed_enabled_at_stamp_warns_at_most_hourly(kv, monkeypatch, caplog, tmp_path):
    # each tick is a fresh process: the limit lives in a marker file, not memory
    monkeypatch.setenv("SPLUNK_HOME", str(tmp_path))
    cfg = kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)
    del cfg["schedule"]["enabled_at"]
    kv.upsert(notify.CONFIG_COLL, notify.CONFIG_KEY, cfg)
    real = kv.upsert

    def upsert(coll, key, doc):
        if coll == notify.CONFIG_COLL:
            raise RuntimeError("kv down")
        real(coll, key, doc)

    monkeypatch.setattr(kv, "upsert", upsert)
    with caplog.at_level(logging.WARNING, logger=notify.logger.name):
        for t in (0, 60, 1800, 3599):
            _tick_push(kv, "SK", now=NEXT_DAY_EARLY + t)
        assert sum("enabled_at" in r.getMessage() for r in caplog.records) == 1
        _tick_push(kv, "SK", now=NEXT_DAY_EARLY + 3600)
        assert sum("enabled_at" in r.getMessage() for r in caplog.records) == 2
    assert (tmp_path / "var" / "run" / "rst_copilot" / "push_stamp_warned.daily").is_file()


def test_unwritable_stamp_warning_marker_never_hides_the_warning(kv, monkeypatch, caplog, tmp_path):
    blocker = tmp_path / "home"
    blocker.write_text("")  # SPLUNK_HOME is a file -> marker dir can't be created
    monkeypatch.setenv("SPLUNK_HOME", str(blocker))
    cfg = kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)
    del cfg["schedule"]["enabled_at"]
    kv.upsert(notify.CONFIG_COLL, notify.CONFIG_KEY, cfg)
    real = kv.upsert
    monkeypatch.setattr(kv, "upsert", lambda c, k, d: (_ for _ in ()).throw(RuntimeError("kv down"))
                        if c == notify.CONFIG_COLL else real(c, k, d))
    with caplog.at_level(logging.WARNING, logger=notify.logger.name):
        for t in (0, 60):
            _tick_push(kv, "SK", now=NEXT_DAY_EARLY + t)
    assert sum("enabled_at" in r.getMessage() for r in caplog.records) == 2


def test_en_card_labels_are_unique():
    # _ZH (en -> zh webhook field names) is the reverse of _EN: a shared English
    # text would map two zh labels to one.
    assert len(set(channels._EN.values())) == len(channels._EN)
    assert all(channels._ZH[en] == zh for zh, en in channels._EN.items())


def test_unresolvable_tz_warns_at_most_hourly_across_tick_processes(monkeypatch, caplog, tmp_path):
    monkeypatch.setenv("SPLUNK_HOME", str(tmp_path))
    with caplog.at_level(logging.WARNING, logger=notify.logger.name):
        for t in (0, 60, 3599, 3600, 3660):
            monkeypatch.setattr(notify, "_TZ_WARNED", set())  # each tick is a fresh process
            monkeypatch.setattr(notify.time, "time", lambda t=t: NOW + t)
            assert notify.push_due_at("daily", NOW, 1, "Not/AZone") == NOW - 3600
    assert caplog.text.count("can't be resolved") == 2
    assert (tmp_path / "var" / "run" / "rst_copilot" / "tz_warned.Not_AZone").is_file()


def test_unwritable_tz_warning_marker_never_hides_the_warning(monkeypatch, caplog, tmp_path):
    blocker = tmp_path / "home"
    blocker.write_text("")
    monkeypatch.setenv("SPLUNK_HOME", str(blocker))
    with caplog.at_level(logging.WARNING, logger=notify.logger.name):
        for _ in range(2):
            monkeypatch.setattr(notify, "_TZ_WARNED", set())
            notify.push_due_at("daily", NOW, 1, "Not/AZone")
    assert caplog.text.count("can't be resolved") == 2


@pytest.mark.parametrize("bad", ["garbage", ["daily"], 5, None])
def test_invalid_schedule_counts_as_nothing_scheduled(kv, bad):
    _set_schedule(kv, enabled_at={})
    cfg = kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)
    cfg["schedule"] = bad
    kv.upsert(notify.CONFIG_COLL, notify.CONFIG_KEY, cfg)
    assert _tick_push(kv, "SK", now=NOW) == []  # no crash, no push
    assert _deliveries(kv) == []
    assert notify.get_config(kv)["schedule"]["periods"] == []
    notify.save_schedule(kv, {"periods": ["daily"], "hour": 9, "tz": "UTC"}, now=100.0)  # recoverable
    assert kv.get(notify.CONFIG_COLL, notify.CONFIG_KEY)["schedule"]["enabled_at"] == {"daily": 100.0}


@pytest.mark.parametrize("bad", ["daily", {"daily": 1}, 5, [["daily"]]])
def test_invalid_schedule_periods_count_as_none(kv, bad):
    _set_schedule(kv, periods=bad)
    assert _tick_push(kv, "SK", now=NOW) == []
    assert _deliveries(kv) == []
    notify.upsert_target(kv, "SK", {**TARGET, "name": "renamed"})  # no crash on the target path either


@pytest.mark.parametrize("bad", [25, -1, "abc", float("inf"), None, [7]])
def test_invalid_schedule_hour_falls_back_to_default(kv, bad):
    _set_schedule(kv, hour=bad)
    assert notify.get_config(kv)["schedule"]["hour"] == 9
    _tick_push(kv, "SK", now=NOW)  # no crash in push_due_at


@pytest.mark.parametrize("bad", [5, ["Asia/Shanghai"], {"a": 1}])
def test_non_string_tz_is_returned_as_string(kv, bad):
    _set_schedule(kv, tz=bad)
    assert notify.get_config(kv)["schedule"]["tz"] == str(bad)  # the form calls tz.trim()
    _tick_push(kv, "SK", now=NOW)
