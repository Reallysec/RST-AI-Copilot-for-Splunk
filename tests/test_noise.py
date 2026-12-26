# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""P1 告警降噪：按规则折叠三处处置 → FP 率；建议归一化；应用/回滚的 saved search 写法。

真 LLM 与真搜索在容器里走查（walk_triage.mjs WALK_NOISE=1）；这里盯纯逻辑与
handler 的闸 / 备份形状（mock splunk.rest）。
"""
from __future__ import annotations

import json
import time

import pytest
import splunk.entity as entity
import splunk.rest as rest

import copilot_noise as N
from copilot_api_errors import ApiError


def test_demo_self_check():
    N.demo()


def test_thresholds_from_conf_with_bad_values():
    th = N.thresholds({"fp_rate_threshold": "0.8", "min_alerts": "abc", "days": ""})
    assert th["fp_rate_threshold"] == 0.8 and th["min_alerts"] == 10 and th["days"] == 30


def test_notable_spl_scopes_index_and_window():
    spl = N.notable_spl('my"idx', 14)
    assert spl.startswith('search index="my\\"idx" earliest=-14d')
    assert "by rule_name subject_field subject_value" in spl


def test_fp_rate_counts_only_judged_alerts():
    acc = {}
    N.fold_notable([{"rule_name": "R", "subject_field": "src", "subject_value": "1.1.1.1",
                     "total": 100, "fp": 5, "tp": 5}], acc)
    r = N.finish(acc, N.thresholds(None))[0]
    assert r["open"] == 90 and r["judged"] == 10 and r["fp_rate"] == 0.5 and not r["noisy"]


def test_state_join_skips_unmarked_and_unknown_clusters():
    acc = {}
    batches = [{"value": {"result": {"clusters": [
        {"cluster_id": "a", "rule_id": "R", "count": 4},
        {"cluster_id": "b", "rule_id": "R", "count": 6},
        {"cluster_id": "c", "rule_id": "", "count": 9},
    ]}}}]
    N.fold_state(batches, {"a": "fp", "c": "fp", "zzz": "handled"}, acc)
    r = N.finish(acc, N.thresholds(None))
    assert len(r) == 1 and r[0]["fp"] == 4 and r[0]["total"] == 4


def test_old_triage_runs_outside_window_are_ignored():
    acc = {}
    N.fold_triage_runs([{"search_name": "R", "ts": time.time() - 40 * 86400,
                         "clusters": [{"count": 5, "action": "dismiss"}]}], acc, 30)
    assert acc == {}


# ---- handlers ---------------------------------------------------------------

class _Conf:
    """confInfo['result'].append(k, v) 的最小替身。"""
    def __init__(self):
        self.data = {}

    def __getitem__(self, _name):
        return self

    def append(self, k, v):
        self.data[k] = v


def _caps(monkeypatch, caps):
    monkeypatch.setattr(entity, "getEntities", lambda *a, **k: {"c": {"capabilities": list(caps), "roles": ["user"]}})
    monkeypatch.setattr(entity, "getEntity", lambda *a, **k: {})


def _args(d):
    return type("A", (), {"data": {k: [v] for k, v in d.items()}})()


def test_noise_stats_op_folds_sources(monkeypatch):
    import copilot_triage_results_handler as H
    import copilot_triage_results
    _caps(monkeypatch, {"copilot_use"})
    monkeypatch.setattr(N, "stats", lambda sk, conf, index: {"rules": [{"rule_name": "R"}], "index": index})
    monkeypatch.setattr(copilot_triage_results, "list_runs", lambda *a, **k: [])
    h = H.CopilotTriageResultsHandler.__new__(H.CopilotTriageResultsHandler)
    h.getSessionKey = lambda: "sk"
    h.callerArgs = _args({"op": "noise_stats"})
    conf = _Conf()
    h.handleList(conf)
    out = json.loads(conf.data["stats"])
    assert out["rules"][0]["rule_name"] == "R" and out["index"] == "notable"


def _deploy_handler(monkeypatch, caps, saved: dict, user="alice"):
    """Fake splunkd: one saved search "R" (any app) + an in-memory copilot_state."""
    import copilot_deploy_handler as D
    import copilot_state_handler as S
    _caps(monkeypatch, caps)
    state = {}
    monkeypatch.setattr(S, "state_put", lambda kv, u, kind, key, raw: state.__setitem__((u, kind, key), json.loads(raw)))
    monkeypatch.setattr(S, "state_get", lambda kv, u, kind, key: state.get((u, kind, key)))
    monkeypatch.setattr(S, "state_delete", lambda kv, u, kind, key: state.pop((u, kind, key), None))

    def fake_request(path, sessionKey=None, method="GET", postargs=None, getargs=None, jsonargs=None, raiseAllErrors=True):
        if path.startswith("/servicesNS/-/-/saved/searches/") and method == "GET":
            if "missing" in path:
                raise RuntimeError("HTTP 404 Not Found")
            return None, json.dumps({"entry": [{"name": "R", "acl": {"app": "SplunkEnterpriseSecuritySuite"},
                                                "links": {"edit": "/servicesNS/nobody/ES/saved/searches/R"},
                                                "content": saved}]}).encode()
        if path == "/servicesNS/nobody/ES/saved/searches/R" and method == "POST":
            saved.update(postargs or {})
            return None, b"{}"
        raise RuntimeError("unexpected " + method + " " + path)

    monkeypatch.setattr(rest, "simpleRequest", fake_request)
    h = D.CopilotDeployHandler.__new__(D.CopilotDeployHandler)
    h.getSessionKey = lambda: "sk"
    h.userName = user
    return h, state


def test_suppress_apply_backs_up_then_writes_and_revert_restores(monkeypatch):
    saved = {"search": "index=x | stats count by src", "alert.suppress": "0",
             "alert.suppress.fields": "", "alert.suppress.period": ""}
    h, state = _deploy_handler(monkeypatch, {"copilot_use", "copilot_write", "copilot_admin"}, saved)
    h.callerArgs = _args({"op": "suppress_apply", "rule_name": "R",
                          "suggestion": json.dumps({"kind": "suppress", "fields": ["src"], "period": "24h"})})
    conf = _Conf()
    h.handleCreate(conf)
    assert conf.data["ok"] == "true" and conf.data["kind"] == "suppress"
    assert saved["alert.suppress"] == "1" and saved["alert.suppress.fields"] == "src" and saved["alert.suppress.period"] == "24h"
    backup = state[("alice", "noise_backup", "R")]
    assert backup["alert.suppress"] == "0" and backup["edit"].endswith("/saved/searches/R")
    assert backup["changed"] == ["alert.suppress", "alert.suppress.fields", "alert.suppress.period"]

    h.callerArgs = _args({"op": "suppress_revert", "rule_name": "R"})
    conf = _Conf()
    h.handleCreate(conf)
    assert conf.data["ok"] == "true" and saved["alert.suppress"] == "0" and not state
    # revert only re-posts the keys apply touched (Free-licence splunkd rejects unknown alert.* keys)
    assert saved["search"] == "index=x | stats count by src"


def test_suppress_revert_without_backup_is_a_coded_error(monkeypatch):
    h, _state = _deploy_handler(monkeypatch, {"copilot_use", "copilot_write", "copilot_admin"}, {"search": "index=x"})
    h.callerArgs = _args({"op": "suppress_revert", "rule_name": "R"})
    with pytest.raises(ApiError) as ei:
        h.handleCreate(_Conf())
    assert ei.value.code == "noise_no_backup"


def test_suppress_apply_threshold_kind_rejects_non_readonly_spl(monkeypatch):
    saved = {"search": "index=x | stats count by src"}
    h, state = _deploy_handler(monkeypatch, {"copilot_use", "copilot_write", "copilot_admin"}, saved)
    h.callerArgs = _args({"op": "suppress_apply", "rule_name": "R",
                          "suggestion": json.dumps({"kind": "threshold", "spl": "index=x | delete"})})
    with pytest.raises(ApiError):
        h.handleCreate(_Conf())
    assert saved["search"] == "index=x | stats count by src" and not state


def test_suppress_apply_needs_admin(monkeypatch):
    h, _s = _deploy_handler(monkeypatch, {"copilot_use", "copilot_write"}, {"search": "index=x"})
    h.callerArgs = _args({"op": "suppress_apply", "rule_name": "R",
                          "suggestion": json.dumps({"kind": "suppress", "fields": ["src"], "period": "1h"})})
    with pytest.raises(ApiError) as ei:
        h.handleCreate(_Conf())
    assert ei.value.code == "forbidden"


def test_suggest_measures_reduction_and_drops_model_estimates(monkeypatch):
    import copilot_router
    import copilot_config
    monkeypatch.setattr(N, "find_saved_search", lambda sk, name: {"search": "index=x | stats count by src", "edit": "/e", "app": "ES"})
    monkeypatch.setattr(copilot_config, "load_llm_config", lambda sk: {"response_language": "zh"})
    monkeypatch.setattr(copilot_config, "get_masking_mode", lambda sk: "cloud")
    monkeypatch.setattr(copilot_router, "chat_json", lambda *a, **k: ({"suggestions": [
        {"kind": "exclude", "spl": 'index=x NOT src IN ("1.1.1.1") | stats count by src', "est_reduction": 9999},
        {"kind": "suppress", "fields": ["src"], "period": "24h"}]}, "requests", None))
    counts = {"index=x | stats count by src": 100, 'index=x NOT src IN ("1.1.1.1") | stats count by src': 30}

    def fake_oneshot(sk, spl, count=0, earliest=None, latest=None):
        for k, v in counts.items():
            if spl.startswith("search " + k) and "bin _time" not in spl:
                return [{"n": v}]
        return [{"n": 12}]  # suppression groups

    import copilot_schema
    monkeypatch.setattr(copilot_schema, "oneshot", fake_oneshot)
    result, engine, _u = N.suggest("sk", "R", {"total": 100}, 30, "alice")
    ex, sup = result["suggestions"]
    assert result["applicable"] and engine == "requests"
    assert ex["estimate"] == {"ok": True, "reason": "", "before": 100, "after": 30, "reduction": 70}
    # `| stats` rule: suppression collapses whole firings — not measurable here, say so.
    assert sup["estimate"]["ok"] is False and "aggregated" in sup["estimate"]["reason"] and "est_reduction" not in ex
