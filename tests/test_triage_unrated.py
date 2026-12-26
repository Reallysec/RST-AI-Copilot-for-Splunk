# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Run 2026-10-12: the model rated 6 of 7 clusters; the 7th went out as info /
rank 999 with no recommendation while the response claimed scored_clusters=7."""
import json
import types

import copilot_triage_handler as T


class _Result:
    def __init__(self):
        self.data = {}

    def append(self, k, v):
        self.data[k] = v


def test_cluster_the_model_skipped_is_reported_not_rated(monkeypatch):
    alerts = [{"signature": "Brute Force", "src": "10.0.0.1"}, {"signature": "Backup Transfer", "src": "10.0.0.2"}]
    h = object.__new__(T.CopilotTriageHandler)
    h.callerArgs = types.SimpleNamespace(data={"alerts": [json.dumps(alerts)]})
    h.userName = "a"
    for name in ("_require_capability", "_enforce_rate_limit"):
        monkeypatch.setattr(T.CopilotTriageHandler, name, lambda self, *a: None, raising=False)
    monkeypatch.setattr(T.CopilotTriageHandler, "getSessionKey", lambda self: "sk", raising=False)
    monkeypatch.setattr(T, "TRIAGE_SYSTEM_PROMPT", "")
    monkeypatch.setattr(T, "build_triage_prompt", lambda x: json.dumps(x))
    monkeypatch.setattr(T, "get_masking_mode", lambda sk: "airgapped")
    monkeypatch.setattr(T, "load_llm_config", lambda sk: {})
    monkeypatch.setattr(T.copilot_bootstrap, "agentic_available", lambda: False)
    monkeypatch.setattr(T, "KVStore", lambda sk: None)
    monkeypatch.setattr(T.copilot_enrich, "asset_context_block", lambda *a: None)
    monkeypatch.setattr(T.copilot_analysis, "record", lambda *a, **k: None)
    monkeypatch.setattr(T, "audit_record", lambda *a, **k: None)
    clusters = T.cluster_alerts(alerts)
    rated_id = next(c["cluster_id"] for c in clusters if c["signature"] == "Brute Force")
    monkeypatch.setattr(T.copilot_router, "chat_json", lambda *a, **k: (
        {"clusters": [{"cluster_id": rated_id, "severity": "high", "priority_rank": 1, "recommendation": "block"}]},
        "requests", None))

    res = _Result()
    h.handleCreate({"result": res})
    out = res.data
    assert out["scored_clusters"] == "1" and out["total_clusters"] == "2"
    by_sig = {c["signature"]: c for c in json.loads(out["clusters"])}
    assert by_sig["Brute Force"]["rated"] is True
    assert by_sig["Backup Transfer"]["rated"] is False
    # no placeholder rank / intent passed off as the model's; sorted last
    assert by_sig["Backup Transfer"]["priority_rank"] is None and by_sig["Backup Transfer"]["attack_intent"] is None
    assert json.loads(out["clusters"])[-1]["signature"] == "Backup Transfer"
    skipped = json.loads(out["skipped_clusters"])
    assert [s["reason"] for s in skipped] == ["not_rated"] and skipped[0]["cluster_id"] == by_sig["Backup Transfer"]["cluster_id"]


def test_scheduled_auto_triage_marks_unrated_the_same_way(monkeypatch):
    """copilot_autotriage (the alert action) merges ratings through the same
    helper, so its saved runs carry rated / null rank too."""
    import copilot_autotriage as at
    import copilot_triage_results

    alerts = [{"signature": "Brute Force", "src": "10.0.0.1"}, {"signature": "Backup Transfer", "src": "10.0.0.2"}]
    clusters = T.cluster_alerts(alerts)
    rated_id = next(c["cluster_id"] for c in clusters if c["signature"] == "Brute Force")
    saved, audited = {}, {}
    import copilot_gate
    monkeypatch.setattr(copilot_gate, "GateContext", lambda *a: None)
    monkeypatch.setattr("alert_triage_core.TRIAGE_SYSTEM_PROMPT", "")
    monkeypatch.setattr("alert_triage_core.build_triage_prompt", json.dumps)
    import copilot_config
    import copilot_router
    monkeypatch.setattr(copilot_config, "get_masking_mode", lambda sk: "airgapped")
    monkeypatch.setattr(copilot_config, "load_llm_config", lambda sk: {})
    monkeypatch.setattr(copilot_router, "chat_json", lambda *a, **k: (
        {"clusters": [{"cluster_id": rated_id, "severity": "high", "priority_rank": 1}]}, "requests", None))
    monkeypatch.setattr(copilot_triage_results, "save_run", lambda sk, name, owner, merged, summary: saved.update(merged=merged))
    import copilot_audit
    monkeypatch.setattr(copilot_audit, "record", lambda *a, **k: audited.update(k))
    out = at.triage_alert_rows("sk", "rule", "alice", alerts, {})
    assert out["scored_clusters"] == 1 and audited["scored_clusters"] == 1
    assert [(c["signature"], c["rated"], c["priority_rank"]) for c in saved["merged"]] == [
        ("Brute Force", True, 1), ("Backup Transfer", False, None)]
