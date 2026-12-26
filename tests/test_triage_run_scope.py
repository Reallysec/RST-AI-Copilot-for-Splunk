# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""2.0.18: triage dispositions are kept per run. cluster_id is c1…cN again in
every run, so a mark stored under the bare id (10-17 demo: the zh run's c2
opened as 误报 from the en run's c2) attached to an unrelated cluster and was
written back to its notables. Marks are now `run:<run_key>:<cluster_id>`."""
import json
import types

import pytest

import copilot_noise as N
import copilot_state_handler as st
import copilot_triage_handler as T
from test_state_handler import FakeKV


class _Result:
    def __init__(self):
        self.data = {}

    def append(self, k, v):
        self.data[k] = v


def _run_triage(monkeypatch, record, **args):
    alerts = [{"signature": "Brute Force", "src": "10.0.0.1"}]
    h = object.__new__(T.CopilotTriageHandler)
    h.callerArgs = types.SimpleNamespace(data={"alerts": [json.dumps(alerts)], **{k: [v] for k, v in args.items()}})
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
    monkeypatch.setattr(T.copilot_analysis, "record", record)
    monkeypatch.setattr(T, "audit_record", lambda *a, **k: None)
    cid = T.cluster_alerts(alerts)[0]["cluster_id"]
    monkeypatch.setattr(T.copilot_router, "chat_json", lambda *a, **k: (
        {"clusters": [{"cluster_id": cid, "severity": "high", "priority_rank": 1, "recommendation": "block"}]},
        "requests", None))
    res = _Result()
    h.handleCreate({"result": res})
    return res.data


def test_run_id_is_the_archive_record_id(monkeypatch):
    assert _run_triage(monkeypatch, lambda *a, **k: "rec-123")["run_id"] == "rec-123"


def test_the_archive_keeps_the_runs_window(monkeypatch):
    docs = []
    _run_triage(monkeypatch, lambda kv, kind, doc, **k: docs.append(doc) or "r1", window_minutes="7200")
    _run_triage(monkeypatch, lambda kv, kind, doc, **k: docs.append(doc) or "r2", window_minutes="999999")
    _run_triage(monkeypatch, lambda kv, kind, doc, **k: docs.append(doc) or "r3")
    assert [d.get("window_minutes") for d in docs] == [7200, 10080, None]


@pytest.mark.parametrize("record", [lambda *a, **k: None, lambda *a, **k: 1 / 0])
def test_run_id_is_fresh_when_not_archived(monkeypatch, record):
    a = _run_triage(monkeypatch, record)["run_id"]
    b = _run_triage(monkeypatch, record)["run_id"]
    assert a and b and a != b


def test_state_list_scope_returns_only_that_runs_marks():
    kv = FakeKV()
    st.state_put(kv, "u", "triage_status", "run:A:c2", '"fp"', scope="run:A")
    st.state_put(kv, "u", "triage_status", "run:B:c2", '"handled"', scope="run:B")
    st.state_put(kv, "u", "triage_status", "c2", '"escalated"')  # pre-2.0.18 bare key
    st.state_put(kv, "u", "triage_status", "inv:notable:host:h1", '"handled"')
    assert [(i["key"], i["value"]) for i in st.state_list(kv, "u", "triage_status", "run:A")] == [("run:A:c2", "fp")]
    assert st.state_list(kv, "u", "triage_status", "run:C") == []
    assert len(st.state_list(kv, "u", "triage_status")) == 4


def test_noise_reads_a_saved_runs_own_marks_and_legacy_batches_keep_bare_keys():
    clusters = {"clusters": [{"cluster_id": "c2", "rule_id": "R", "count": 3}]}
    batches = [
        {"value": {"run_key": "A", "result": clusters}},
        {"value": {"run_key": "B", "result": clusters}},   # same c2, never marked
        {"value": {"result": clusters}},                   # saved before 2.0.18
    ]
    acc = {}
    N.fold_state(batches, {"run:A:c2": "fp", "c2": "handled"}, acc)
    r = N.finish(acc, N.thresholds(None))[0]
    assert r["total"] == 6 and r["fp"] == 3 and r["tp"] == 3


def test_a_resaved_legacy_batch_keeps_its_bare_key_statistics():
    clusters = {"clusters": [{"cluster_id": "c2", "rule_id": "R", "count": 3},
                             {"cluster_id": "c5", "rule_id": "R", "count": 1}]}
    batches = [{"value": {"run_key": "L", "legacy_keys": True, "result": clusters}}]
    acc = {}
    # c2 marked on the run since it was re-opened wins; c5 still reads its bare key
    N.fold_state(batches, {"run:L:c2": "handled", "c2": "fp", "c5": "fp"}, acc)
    r = N.finish(acc, N.thresholds(None))[0]
    assert r["tp"] == 3 and r["fp"] == 1


class _PruneKV:
    def __init__(self, docs):
        self.docs = {d["_key"]: d for d in docs}
        self.deleted = []

    def query_all(self, collection, query=None, **_):
        return [d for d in self.docs.values() if d.get("kind") == query["kind"]]

    def query(self, collection, query=None, limit=200, skip=0, fields=None, sort=None, **_):
        if "_key" in query:   # the re-check before deleting
            return [self.docs[k] for k in query["_key"]["$in"] if k in self.docs][:limit]
        cutoff = query["updated_at"]["$lt"]
        rows = sorted((d for d in self.docs.values()
                       if d.get("kind") == query["kind"] and d.get("updated_at", 0) < cutoff), key=lambda d: d["_key"])
        return rows[skip:skip + limit]

    def delete(self, collection, key):
        if key in getattr(self, "gone", ()):
            raise RuntimeError("[HTTP 404] Not Found")
        self.deleted.append(key)
        self.docs.pop(key)


def test_old_run_marks_are_pruned_unless_the_run_was_saved():
    old, new = 1.0, 9e12
    kv = _PruneKV([
        {"_key": "a", "kind": N.RUN_STATUS_KIND, "scope": "run:gone", "updated_at": old},
        {"_key": "b", "kind": N.RUN_STATUS_KIND, "scope": "run:saved", "updated_at": old},
        {"_key": "c", "kind": N.RUN_STATUS_KIND, "scope": "run:gone", "updated_at": new},
        {"_key": "d", "kind": "triage_status", "key": "inv:x", "updated_at": old},
        {"_key": "s", "kind": "triage_result", "value": json.dumps({"run_key": "saved"})},
    ])
    assert N.tick_run_status_ttl(kv, "sk") == 1 and kv.deleted == ["a"]


def test_the_prune_runs_from_the_tick():
    import copilot_tick
    assert ("triage_run_status_ttl", "copilot_noise:tick_run_status_ttl") in copilot_tick.TICK_JOBS



def test_kept_old_rows_do_not_block_the_prune(monkeypatch):
    monkeypatch.setattr(N, "_PRUNE_BATCH", 3)
    docs = [{"_key": f"k{i:02}", "kind": N.RUN_STATUS_KIND, "scope": "run:saved", "updated_at": 1.0} for i in range(7)]
    docs += [{"_key": "z1", "kind": N.RUN_STATUS_KIND, "scope": "run:gone", "updated_at": 1.0},
             {"_key": "s", "kind": "triage_result", "value": json.dumps({"run_key": "saved"})}]
    kv = _PruneKV(docs)
    assert N.tick_run_status_ttl(kv, "sk") == 1 and kv.deleted == ["z1"]



def test_a_row_gone_before_its_delete_does_not_stop_the_prune():
    docs = [{"_key": k, "kind": N.RUN_STATUS_KIND, "scope": "run:gone", "updated_at": 1.0} for k in ("a", "b", "c")]
    kv = _PruneKV(docs)
    kv.gone = {"b"}   # deleted elsewhere between collect and delete
    assert N.tick_run_status_ttl(kv, "sk") == 2 and kv.deleted == ["a", "c"]


def test_the_prune_rechecks_rows_before_deleting(monkeypatch):
    docs = [{"_key": "a", "kind": N.RUN_STATUS_KIND, "scope": "run:r1", "updated_at": 1.0},
            {"_key": "b", "kind": N.RUN_STATUS_KIND, "scope": "run:r2", "updated_at": 1.0}]
    kv = _PruneKV(docs)
    real_query = kv.query

    def query(collection, query=None, **k):
        if "_key" in query:   # meanwhile: a was touched, r2 got saved
            kv.docs["a"]["updated_at"] = 9e12
            kv.docs["s"] = {"_key": "s", "kind": "triage_result", "value": json.dumps({"run_key": "r2"})}
        return real_query(collection, query=query, **k)
    kv.query = query
    assert N.tick_run_status_ttl(kv, "sk") == 0 and kv.deleted == []
