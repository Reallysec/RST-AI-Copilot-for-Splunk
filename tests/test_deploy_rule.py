# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""copilot_deploy op=deploy writes what the UI's stanza preview promises: the
trigger (any result fires, tracked) and, when the rule asks for one and ES is
there, the notable action. Without ES the notable is left out and reported."""
from __future__ import annotations

import json

import splunk.entity as entity
import splunk.rest as rest

import copilot_alerts
import copilot_deploy_handler as H


class _Conf:
    def __init__(self):
        self.data = {}

    def append(self, k, v):
        self.data[k] = v


def _deploy(monkeypatch, rule, *, es=True, op="deploy"):
    monkeypatch.setattr(entity, "getEntities",
                        lambda *a, **k: {"c": {"capabilities": ["copilot_use", "copilot_write", "copilot_admin"],
                                               "roles": ["admin"]}})
    calls = []

    def fake_request(path, sessionKey=None, method="GET", postargs=None, raiseAllErrors=True, **kw):
        if path == copilot_alerts.ES_APP_PATH:
            if not es:
                raise RuntimeError("HTTP 404 Not Found")
            return None, b"{}"
        if op == "update" and method == "GET":  # the rule exists and is ours
            return None, json.dumps({"entry": [{"acl": {"app": H.APP_NAME}}]}).encode()
        calls.append((method, path, dict(postargs or {})))
        return None, b"{}"

    monkeypatch.setattr(rest, "simpleRequest", fake_request)
    monkeypatch.setattr(H.CopilotDeployHandler, "_require_feature", lambda self, f: None, raising=False)
    import copilot_audit
    monkeypatch.setattr(copilot_audit, "record", lambda *a, **k: None)
    monkeypatch.setattr(H, "audit_record", lambda *a, **k: None)
    h = H.CopilotDeployHandler.__new__(H.CopilotDeployHandler)
    h.getSessionKey = lambda: "sk"
    h.userName = "admin"
    h.callerArgs = type("A", (), {"data": {"op": [op], "rule": [json.dumps(rule)]}})()
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    return conf["result"].data, calls[-1][2]


RULE = {"name": "SSH brute force", "search": "index=auth action=failure | stats count by src",
        "cron_schedule": "*/15 * * * *", "earliest": "-15m", "latest": "now", "severity": "high"}


def test_deploy_writes_trigger(monkeypatch):
    res, args = _deploy(monkeypatch, RULE)
    assert args["alert_type"] == "number of events"
    assert args["alert_comparator"] == "greater than" and args["alert_threshold"] == "0"
    assert args["alert.track"] == "1" and args["is_scheduled"] == "0"
    assert res["notable"] == "off" and "action.notable" not in args


def test_notable_rule_on_es_gets_notable_action(monkeypatch):
    res, args = _deploy(monkeypatch, {**RULE, "notable": True}, es=True)
    assert res["notable"] == "on"
    assert args["actions"] == "notable" and args["action.notable"] == "1"
    assert args["action.notable.param.severity"] == "high"
    assert args["action.notable.param.rule_title"] == "SSH brute force"


def test_notable_rule_without_es_deploys_plain_alert(monkeypatch):
    res, args = _deploy(monkeypatch, {**RULE, "notable": True}, es=False)
    assert res["notable"] == "no_es"
    assert "action.notable" not in args and "actions" not in args
    assert args["alert_type"] == "number of events"


# --- noise apply keeps the original rule in its backup (audit #3) ---------------

FIELDS = ("search", "alert.suppress", "alert.suppress.fields", "alert.suppress.period")
ORIGINAL = {"edit": "/servicesNS/nobody/search/saved/searches/r", "search": "index=a",
            "alert.suppress": "0", "alert.suppress.fields": "", "alert.suppress.period": ""}


def test_first_apply_backs_up_the_rule_as_it_is():
    b = H._merge_noise_backup(None, ORIGINAL, {"search": "index=a NOT x"}, FIELDS)
    assert b["search"] == "index=a" and b["changed"] == ["search"]


def test_second_apply_of_same_kind_keeps_the_original():
    first = H._merge_noise_backup(None, ORIGINAL, {"search": "index=a NOT x"}, FIELDS)
    edited = {**ORIGINAL, "search": "index=a NOT x"}
    second = H._merge_noise_backup(first, edited, {"search": "index=a NOT x NOT y"}, FIELDS)
    assert second["search"] == "index=a"
    assert second["changed"] == ["search"]


def test_suppress_then_threshold_reverts_both_to_the_original():
    sup = {"alert.suppress": "1", "alert.suppress.fields": "src", "alert.suppress.period": "1h"}
    first = H._merge_noise_backup(None, ORIGINAL, sup, FIELDS)
    edited = {**ORIGINAL, **sup}
    second = H._merge_noise_backup(first, edited, {"search": "index=a | where count>5"}, FIELDS)
    assert second["changed"] == sorted(["search", *sup])
    assert {k: second[k] for k in second["changed"]} == {k: ORIGINAL[k] for k in second["changed"]}


def test_backup_for_another_rule_path_is_not_reused():
    stale = {**ORIGINAL, "edit": "/servicesNS/nobody/other/saved/searches/r", "search": "old"}
    b = H._merge_noise_backup(stale, ORIGINAL, {"search": "new"}, FIELDS)
    assert b["search"] == "index=a" and b["edit"] == ORIGINAL["edit"]


def test_edit_without_a_known_severity_keeps_the_stored_one(monkeypatch):
    """Audit M: an edit used to turn an unmapped severity into 'low'."""
    _, args = _deploy(monkeypatch, {**RULE, "severity": ""}, op="update")
    assert "alert.severity" not in args
    _, args = _deploy(monkeypatch, {**RULE, "severity": "critical"}, op="update")
    assert args["alert.severity"] == "6"
