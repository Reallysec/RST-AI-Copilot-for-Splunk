# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""copilot_deploy op=save_search — first-page "save as Report / Alert" lands in the
USER's search-app namespace (Splunk's Reports / Alerts pages), passes the
read-only guard, and needs copilot_write."""
from __future__ import annotations

import json

import pytest
import splunk.entity as entity
import splunk.rest as rest

import copilot_deploy_handler as H
from copilot_api_errors import ApiError


class _Conf:
    def __init__(self):
        self.data = {}

    def append(self, k, v):
        self.data[k] = v


def _handler(monkeypatch, caps, args, *, exists=False):
    monkeypatch.setattr(entity, "getEntities",
                        lambda *a, **k: {"c": {"capabilities": list(caps), "roles": ["user"]}})
    calls = []

    def fake_request(path, sessionKey=None, method="GET", postargs=None, raiseAllErrors=True):
        calls.append((method, path, dict(postargs or {})))
        if exists and "name" in (postargs or {}):
            raise RuntimeError("HTTP 409 Conflict: An object with name=x already exists")
        return None, b"{}"

    monkeypatch.setattr(rest, "simpleRequest", fake_request)
    import copilot_audit
    monkeypatch.setattr(copilot_audit, "record", lambda *a, **k: None)
    h = H.CopilotDeployHandler.__new__(H.CopilotDeployHandler)
    h.getSessionKey = lambda: "sk"
    h.userName = "alice"
    h.callerArgs = type("A", (), {"data": {k: [v] for k, v in args.items()}})()
    return h, calls


ANALYST = {"copilot_use", "copilot_write"}


def test_report_saved_in_user_namespace(monkeypatch):
    h, calls = _handler(monkeypatch, ANALYST, {"op": "save_search", "kind": "report",
                                               "rule_name": "失败登录", "spl": "index=x | stats count"})
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    assert conf["result"].data["ok"] == "true" and conf["result"].data["kind"] == "report"
    m, path, args = calls[0]
    assert (m, path) == ("POST", "/servicesNS/alice/search/saved/searches")
    assert args["name"] == "失败登录" and args["is_scheduled"] == "0" and args["search"] == "index=x | stats count"
    assert conf["result"].data["url"].startswith("/app/search/report?s=")


def test_alert_gets_schedule_and_trigger(monkeypatch):
    h, calls = _handler(monkeypatch, ANALYST, {"op": "save_search", "kind": "alert", "cron": "0 * * * *",
                                               "rule_name": "a", "spl": "index=x"})
    h.handleCreate({"result": _Conf()})
    args = calls[0][2]
    assert args["is_scheduled"] == "1" and args["cron_schedule"] == "0 * * * *"
    assert args["alert_type"] == "number of events" and args["alert_threshold"] == "0"


def test_existing_name_updates(monkeypatch):
    h, calls = _handler(monkeypatch, ANALYST, {"op": "save_search", "rule_name": "a", "spl": "index=x"}, exists=True)
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    assert conf["result"].data["updated"] == "true"
    assert calls[1][1].endswith("/saved/searches/a") and "name" not in calls[1][2]


def test_non_readonly_spl_rejected(monkeypatch):
    h, _ = _handler(monkeypatch, ANALYST, {"op": "save_search", "rule_name": "a", "spl": "index=x | delete"})
    with pytest.raises(ApiError) as ei:
        h.handleCreate({"result": _Conf()})
    assert json.loads(str(ei.value))["code"] == "deploy_rejected"


@pytest.mark.parametrize("bad", ["../victim", "a/b", "a\\b", "x\nrm"])
def test_traversal_name_rejected(monkeypatch, bad):
    # A name that could escape the REST path must be refused before any request.
    h, calls = _handler(monkeypatch, ANALYST, {"op": "save_search", "rule_name": bad, "spl": "index=x"})
    with pytest.raises(Exception):
        h.handleCreate({"result": _Conf()})
    assert calls == []


def test_viewer_cannot_save(monkeypatch):
    h, _ = _handler(monkeypatch, {"copilot_use"}, {"op": "save_search", "rule_name": "a", "spl": "index=x"})
    with pytest.raises(ApiError) as ei:
        h.handleCreate({"result": _Conf()})
    assert json.loads(str(ei.value))["code"] == "forbidden"
