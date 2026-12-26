# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""MITRE 覆盖：三种来源的 T-id 提取、父格汇总、handler op=mitre_coverage 形状。"""
from __future__ import annotations

import json

import splunk.rest as rest

import copilot_deploy_handler as H
import copilot_mitre as M


def _entry(name, app, content):
    return {"name": name, "acl": {"app": app}, "content": content}


OWN = _entry("rst-bf", "rst_splunk_ai_copilot",
             {"description": "SSH brute force\nMITRE: T1110, T1110.001", "is_scheduled": "1", "disabled": "0"})
ES = _entry("ES - Excessive Failed Logins", "SA-AccessProtection",
            {"action.correlationsearch.annotations": json.dumps({"mitre_attack": ["T1110"], "nist": ["DE.CM"]}),
             "is_scheduled": "1", "disabled": "1"})
OTHER = _entry("valid accounts", "search", {"action.notable.param.mitre_attack": "T1078,T1078.004"})
FALLBACK = _entry("Lateral movement via T1021.001 rdp", "search", {"description": ""})
NOISE = _entry("plain", "search", {"search": "index=x | stats count", "description": "no technique here"})


def test_table_loads_with_kill_chain_order_and_subs():
    t = M.load()
    shorts = [x["short"] for x in t["tactics"]]
    assert shorts[0] == "reconnaissance" and shorts[-1] == "impact" and len(shorts) >= 14
    by_id = {x["id"]: x for x in t["techniques"]}
    assert by_id["T1110"]["is_sub"] is False and by_id["T1110.001"]["is_sub"] is True
    assert "credential-access" in by_id["T1110"]["tactics"]


def test_techniques_of_three_sources_and_fallback():
    assert M.techniques_of(OWN) == ["T1110", "T1110.001"]
    assert M.techniques_of(ES) == ["T1110"]
    assert M.techniques_of(OTHER) == ["T1078", "T1078.004"]
    assert M.techniques_of(FALLBACK) == ["T1021.001"]
    assert M.techniques_of(NOISE) == []


def test_coverage_rolls_subs_into_parent_and_dedups_per_rule():
    cov = M.coverage([OWN, ES, OTHER, FALLBACK, NOISE], "rst_splunk_ai_copilot")
    assert cov["rules_scanned"] == 4
    t1110 = cov["techniques"]["T1110"]
    # OWN lists T1110 and T1110.001 → still ONE rule in the parent cell; ES adds the second.
    assert t1110["count"] == 2 and {r["name"] for r in t1110["rules"]} == {"rst-bf", "ES - Excessive Failed Logins"}
    own = next(r for r in t1110["rules"] if r["name"] == "rst-bf")
    assert own["own"] is True and own["enabled"] is True
    es = next(r for r in t1110["rules"] if r["app"] == "SA-AccessProtection")
    assert es["own"] is False and es["enabled"] is False  # disabled=1
    assert cov["techniques"]["T1021"]["count"] == 1 and cov["techniques"]["T1021.001"]["count"] == 1
    # T1078 spans several tactics: each tactic row counts it, the global count once.
    rows = {r["short"]: r for r in cov["tactics"]}
    assert rows["persistence"]["covered"] >= 1 and rows["initial-access"]["covered"] >= 1
    assert cov["covered"] == 3  # T1110, T1078, T1021
    assert cov["total"] > 150


def test_handler_mitre_coverage_shape(monkeypatch):
    seen = {}

    def fake_request(path, sessionKey=None, method="GET", postargs=None, raiseAllErrors=True):
        seen["path"] = path
        return None, json.dumps({"entry": [OWN, ES]}).encode()

    monkeypatch.setattr(rest, "simpleRequest", fake_request)
    h = H.CopilotDeployHandler.__new__(H.CopilotDeployHandler)
    h.getSessionKey = lambda: "sk"
    h.callerArgs = type("A", (), {"data": {"op": ["mitre_coverage"]}})()

    class _Conf(dict):
        def __getitem__(self, k):
            return self.setdefault(k, _Res())

    class _Res:
        def __init__(self):
            self.d = {}

        def append(self, k, v):
            self.d[k] = v

    conf = _Conf()
    h.handleList(conf)
    assert seen["path"].startswith("/servicesNS/-/-/saved/searches")  # all apps, not just ours
    cov = json.loads(conf["result"].d["coverage"])
    attack = json.loads(conf["result"].d["attack"])
    assert cov["techniques"]["T1110"]["count"] == 2
    assert len(attack["tactics"]) >= 14 and attack["techniques"][0]["id"].startswith("T")
