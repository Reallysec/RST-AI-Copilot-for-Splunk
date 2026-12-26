# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""One-click demo data + onboarding checklist signals."""
from __future__ import annotations

import json
import os
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_BIN = os.path.join(_ROOT, "bin")
if _BIN not in sys.path:
    sys.path.insert(0, _BIN)

import splunk.rest as rest  # noqa: E402  (conftest fake)

import copilot_demo_seed as ds  # noqa: E402
import copilot_onboarding as ob  # noqa: E402
import copilot_onboarding_handler as oh  # noqa: E402
from copilot_api_errors import ApiError  # noqa: E402


def test_events_deterministic_and_shaped():
    a = ds.events(now=1_800_000_000, seed=11)
    assert a == ds.events(now=1_800_000_000, seed=11)
    assert len(a) == 400
    assert {s for s, _ in a} == {"rst:notable", "linux_secure", "pan:traffic"}
    # nothing in the events themselves says "demo": models second-guess data that does
    assert not any("demo" in l.lower() for _, l in a)
    # every line starts with an ISO timestamp so Splunk sets _time from it
    assert all(l[4] == "-" and l[10] == "T" for _, l in a)
    assert all(n.startswith(ds.RULE_PREFIX) for n, _, _ in ds._DEMO_RULES)


class _Resp:
    def __init__(self, status):
        self.status = status


def test_run_is_idempotent_when_index_has_events(monkeypatch):
    calls = []
    monkeypatch.setattr(rest, "simpleRequest", lambda path, **kw: calls.append(path) or (_Resp(200), b"{}"))
    monkeypatch.setattr(ds, "status", lambda sk: {"index": ds.DEMO_INDEX, "exists": True, "events": 400,
                                                  "lookup": ds.LOOKUP_NAME, "rules": []})
    out = ds.run("sk")
    assert out["seeded"] is False and calls == []


def test_run_creates_index_writes_events_lookup_rules(monkeypatch):
    calls = []

    def fake(path, **kw):
        calls.append((kw.get("method", "GET"), path.split("?")[0], kw.get("postargs"), kw.get("jsonargs")))
        return _Resp(200), b'{"results": [{"count": "0"}]}'
    monkeypatch.setattr(rest, "simpleRequest", fake)
    statuses = iter([{"exists": False, "events": 0}, {"exists": True, "events": 400}])
    monkeypatch.setattr(ds, "status", lambda sk: {"index": ds.DEMO_INDEX, "lookup": ds.LOOKUP_NAME, "rules": [], **next(statuses)})
    out = ds.run("sk")
    assert out["seeded"] is True and out["written"] == 400
    methods_paths = [(m, p) for m, p, _, _ in calls]
    assert ("POST", "/services/data/indexes") in methods_paths
    assert sum(1 for m, p in methods_paths if p == "/services/receivers/simple") == 3
    # lookup goes through a oneshot search ending in outputlookup
    ol = [j for m, p, pa, j in calls if p.endswith("/search/jobs") for j in [pa and pa.get("search")]]
    assert any(s and s.strip().endswith(f"| outputlookup {ds.LOOKUP_NAME}") for s in ol)
    assert sum(1 for m, p in methods_paths if p.endswith("/saved/searches")) == len(ds._DEMO_RULES)


def test_remove_deletes_only_prefixed_objects(monkeypatch):
    deleted = []

    def fake(path, **kw):
        if kw.get("method") == "DELETE":
            deleted.append(path)
        return _Resp(200), b"{}"
    monkeypatch.setattr(rest, "simpleRequest", fake)
    out = ds.remove("sk")
    assert out["index"] and out["lookup"] and out["rules"] == len(ds._DEMO_RULES)
    assert all("rst_copilot_demo" in p or "RST%20Copilot%20Demo" in p for p in deleted), deleted


def test_checklist_signals_report_unknown_not_green():
    assert ob.whitelist_set({"agentic_index_whitelist": "main"}) is True
    assert ob.whitelist_set({"agentic_index_whitelist": ""}) is False

    class Boom(dict):
        def get(self, *_a):
            raise RuntimeError("x")
    assert ob.whitelist_set(Boom()) is None


def test_seed_and_remove_are_admin_only(monkeypatch):
    import splunk.entity as entity
    monkeypatch.setattr(entity, "getEntities", lambda *a, **k: {"c": {"capabilities": ["copilot_use", "copilot_write"]}})
    h = oh.CopilotOnboardingHandler()
    h.getSessionKey = lambda: "sk"
    h.callerArgs = type("A", (), {"data": {"op": ["seed_demo"]}})()
    with pytest.raises(ApiError) as ei:
        h.handleCreate({"result": None})
    assert json.loads(str(ei.value))["code"] == "forbidden"
