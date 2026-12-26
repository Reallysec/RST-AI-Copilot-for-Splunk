# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Release notes in the package and the update history."""
import json
import pathlib

import pytest

import copilot_release_notes as rn
import copilot_update as up

ROOT = pathlib.Path(__file__).resolve().parent.parent

ARTS = [{"kind": "spl-fallback", "sha256": "a" * 64, "size": 10}]


def _note(v, zh="中", en="en"):
    return {"version": v, "published_at": "2026-01-01T00:00:00Z", "notes_zh": zh, "notes_en": en}


class KV:
    def __init__(self):
        self.docs = {}

    def get(self, _c, key):
        return self.docs.get(key)

    def upsert(self, _c, key, doc):
        assert isinstance(doc["value"], str)      # the collection field is a string
        self.docs[key] = doc


# ------------------------------------------------------------------- notes --
def test_shipped_notes_are_bilingual_and_dated_alike():
    files = [rn.parse((ROOT / "docs" / f).read_text(encoding="utf-8")) for f in rn.FILES.values()]
    en, zh = files
    assert set(zh) <= set(en) and {v: zh[v][0] for v in zh} == {v: en[v][0] for v in zh}
    newest = rn.bundled()[0]
    assert newest["notes_zh"] and newest["notes_en"]
    assert newest["version"] == up.current_version()
    allowed = {"升级前请注意", "新增", "改进", "修复", "安全", "升级说明"}
    allowed_en = {"Before you upgrade", "New", "Improvements", "Fixes", "Security", "Upgrade notes"}
    for v, (_d, body) in en.items():
        if rn._ver(v) > (2, 0, 25):         # earlier notes were published without fixed headings
            assert {ln[4:] for ln in body.splitlines() if ln.startswith("### ")} <= allowed_en, v
    for v, (_d, body) in zh.items():
        assert {ln[4:] for ln in body.splitlines() if ln.startswith("### ")} <= allowed, v


def test_between_covers_skipped_versions_and_orders_numerically():
    notes = rn.clean([_note("2.0.9"), _note("2.0.10"), _note("2.0.11"), _note("2.1.0")])
    assert [n["version"] for n in rn.between(notes, "2.0.9", "2.0.11")] == ["2.0.11", "2.0.10"]
    assert rn.between(notes, "", "2.0.11") == []


@pytest.mark.parametrize("raw", [None, "x", {}, [1, {}, {"version": "../x", "notes_en": "a"},
                                               {"version": "1.0.0", "notes_en": 5}]])
def test_malformed_manifest_notes_are_dropped(raw):
    assert rn.clean(raw) == []


# ----------------------------------------------------------------- history --
def _run(kv, version, job=None, **kw):
    return rn.sync(kv, version, job, **kw)


def test_first_sight_makes_up_no_history():
    kv = KV()
    log = _run(kv, "2.1.0", {"phase": "installed", "version": "2.1.0", "started_at": 1})
    assert log["records"] == [] and log["notice"] is None
    v = rn.view(log, [_note(x) for x in ("2.2.0", "2.1.0", "2.0.2", "2.0.1", "2.0.0")], "2.1.0")
    assert [n["version"] for n in v["recent"]] == ["2.1.0", "2.0.2", "2.0.1"] and v["records"] == []


def test_online_update_is_recorded_once_with_skipped_versions():
    kv = KV()
    _run(kv, "2.0.1")
    job = {"phase": "installed", "version": "2.0.3", "started_at": 5, "updated_at": 50, "user": "ada"}
    log = _run(kv, "2.0.3", job)
    assert _run(kv, "2.0.3", job) == log and len(log["records"]) == 1
    r = log["records"][0]
    assert (r["from"], r["to"], r["result"], r["method"], r["user"], r["at"]) == (
        "2.0.1", "2.0.3", "success", "online", "ada", 50)
    v = rn.view(log, [_note("2.0.3"), _note("2.0.2"), _note("2.0.1")], "2.0.3")
    assert [n["version"] for n in v["records"][0]["notes"]] == ["2.0.3", "2.0.2"] == [
        n["version"] for n in v["notice"]["notes"]]


def test_update_under_way_at_first_sight_is_recorded_when_it_ends():
    job = {"from_version": "2.0.1", "version": "2.0.2", "started_at": 7, "updated_at": 9, "user": "ada"}
    for phase in ("downloading", "installed"):          # installed = waiting for the restart
        kv = KV()
        _run(kv, "2.0.1", {**job, "phase": phase})
        r = _run(kv, "2.0.2", {**job, "phase": "installed"})["records"]
        assert [(x["method"], x["user"]) for x in r] == [("online", "ada")]
    kv = KV()
    _run(kv, "2.0.1", {**job, "phase": "downloading"})
    assert _run(kv, "2.0.1", {**job, "phase": "failed"})["records"][0]["result"] == "failed"


def test_installed_job_is_not_credited_with_a_later_package():
    kv = KV()
    _run(kv, "2.0.1")
    job = {"phase": "installed", "version": "2.0.2", "started_at": 7, "user": "ada"}
    _run(kv, "2.0.3", job)                              # another package went over it before the restart
    _run(kv, "2.0.1", job)
    assert {r["method"] for r in _run(kv, "2.0.2", job)["records"]} == {"package"}


def test_leftover_job_from_before_the_history_is_never_credited():
    kv = KV()
    job = {"phase": "installed", "from_version": "2.0.1", "version": "2.0.2", "started_at": 7, "user": "ada"}
    _run(kv, "2.0.3", job)
    assert {r["method"] for r in _run(kv, "2.0.2", job)["records"]} == {"package"}


def test_update_outside_the_app_and_rollback():
    kv = KV()
    _run(kv, "2.0.1")
    log = _run(kv, "2.0.2")
    assert log["records"][0]["method"] == "package" and log["records"][0]["user"] == ""
    log = _run(kv, "2.0.1")
    assert log["records"][0]["result"] == "rolled_back" and log["records"][0]["to"] == "2.0.1"
    assert log["notice"] is None


def test_rolling_cluster_update_is_not_a_rollback():
    kv = KV()
    _run(kv, "2.0.1", rollbacks=False)
    for v in ("2.0.2", "2.0.1", "2.0.2", "2.0.1", "2.0.2"):
        log = _run(kv, v, rollbacks=False)
    assert [(r["from"], r["to"]) for r in log["records"]] == [("2.0.1", "2.0.2")]


def test_failed_update_keeps_the_version_and_the_offered_notes():
    kv = KV()
    _run(kv, "2.0.1")
    _run(kv, "2.0.1", {"phase": "failed", "started_at": 1, "error": "no network"})   # the check failed: no update
    job = {"phase": "failed", "version": "2.0.2", "started_at": 2, "updated_at": 9, "error": "boom",
           "error_code": "update_install_failed", "notes": [_note("2.0.2")]}
    log = _run(kv, "2.0.1", job)
    assert _run(kv, "2.0.1", job) == log and [r["result"] for r in log["records"]] == ["failed"]
    assert log["version"] == "2.0.1" and log["notice"] is None
    v = rn.view(log, [_note("2.0.1")], "2.0.1")
    assert v["records"][0]["error"] == "boom" and v["records"][0]["notes"][0]["version"] == "2.0.2"


def test_only_three_updates_are_kept_and_unread_ones_share_a_notice():
    kv = KV()
    for i in range(1, 6):
        log = _run(kv, f"2.0.{i}")
    assert [r["to"] for r in log["records"]] == ["2.0.5", "2.0.4", "2.0.3"]
    assert log["notice"] == {"from": "2.0.1", "to": "2.0.5"}


def test_acknowledge_hides_the_notice_for_everyone_but_not_a_newer_one():
    kv = KV()
    _run(kv, "2.0.1")
    _run(kv, "2.0.2")
    _run(kv, "2.0.3")
    assert rn.acknowledge(kv, "2.0.2")["notice"]
    rn.acknowledge(kv, "2.0.3")
    assert _run(kv, "2.0.3")["notice"] is None


def test_pending_restart_still_runs_the_old_version():
    job = {"phase": "installed", "from_version": "2.0.1", "boot": "100"}
    assert rn.running_version("2.0.2", job, "100") == "2.0.1"
    assert rn.running_version("2.0.2", job, "200") == "2.0.2"


def test_history_and_ack_work_in_the_splunkbase_package(monkeypatch):
    import copilot_update_handler as uh
    import splunk.entity as entity
    kv = KV()
    monkeypatch.setattr(uh, "KVStore", lambda _k: kv)
    monkeypatch.setattr(entity, "getEntity", lambda *_a, **_k: {"enabled": "0"})
    monkeypatch.setattr(up, "read_state", lambda: None)
    _run(kv, "2.0.1")

    class Res(dict):
        def append(self, k, v):
            self[k] = v

    def call(method, **args):
        h = uh.CopilotUpdateHandler.__new__(uh.CopilotUpdateHandler)
        caps = []
        h.getSessionKey = lambda: "sk"
        h._require_capability = caps.append
        h.callerArgs = type("A", (), {"data": {k: [v] for k, v in args.items()}})()
        out = Res()
        getattr(h, method)({"result": out})
        assert caps == [uh.copilot_base.CAP_ADMIN]
        return out
    h = json.loads(call("handleList", view="history")["history"])
    assert h["notice"]["to"] == up.current_version() and h["records"][0]["notes"]
    call("handleCreate", op="ack", to=up.current_version())
    assert json.loads(call("handleList", view="history")["history"])["notice"] is None
