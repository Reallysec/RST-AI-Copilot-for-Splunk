# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""KB text + embeddings input honour [masking] mode at the outbound boundary."""

import json

import copilot_embeddings as emb
import copilot_kb as kb

RAW = "owner alice@corp.com on 8.8.4.4"
ONCE_PRIVATE = "a***e@corp.com"
TWICE_PRIVATE = "a***e*@corp.com"  # private email masking is not idempotent


class _Resp:
    status_code = 200

    def __init__(self, n):
        self._n = n

    def json(self):
        return {"data": [{"embedding": [1.0, 0.5]} for _ in range(self._n)]}


def _capture_posts(monkeypatch):
    sent = []

    def post(url, headers=None, json=None, timeout=None):
        sent.append(list(json["input"]))
        return _Resp(len(json["input"]))

    monkeypatch.setattr(emb.requests, "post", post)
    return sent


def _cfg(mode):
    return {"base_url": "https://emb.example/v1", "model": "m", "api_key": "k", "mask_mode": mode}


def test_reference_block_masks_for_llm_but_hits_stay_raw():
    hits = [{"title": "runbook for alice@corp.com", "text": RAW, "meta": {}}]
    block = kb.reference_block(hits, "cloud")
    assert "alice@corp.com" not in block and "8.8.4.4" not in block
    assert hits[0]["text"] == RAW and hits[0]["title"] == "runbook for alice@corp.com"  # UI copy


def test_reference_block_airgapped_untouched():
    assert RAW in kb.reference_block([{"title": "t", "text": RAW, "meta": {}}], "airgapped")


def test_reference_block_masks_once():
    block = kb.reference_block([{"title": "t", "text": RAW, "meta": {}}], "private")
    assert ONCE_PRIVATE in block and TWICE_PRIVATE not in block


def test_embed_payload_masked(monkeypatch):
    sent = _capture_posts(monkeypatch)
    assert emb.embed("sk", [RAW], cfg=_cfg("cloud"))
    assert "alice@corp.com" not in sent[0][0] and "8.8.4.4" not in sent[0][0]


def test_embed_masks_once_and_airgapped_untouched(monkeypatch):
    sent = _capture_posts(monkeypatch)
    emb.embed("sk", [RAW], cfg=_cfg("private"))
    emb.embed("sk", [RAW], cfg=_cfg("airgapped"))
    assert ONCE_PRIVATE in sent[0][0] and TWICE_PRIVATE not in sent[0][0]
    assert sent[1] == [RAW]


def test_doc_and_query_embedded_with_same_masking(monkeypatch):
    sent = _capture_posts(monkeypatch)
    monkeypatch.setattr(emb, "config", lambda sk: _cfg("cloud"))
    stored = []
    monkeypatch.setattr(kb.rest, "simpleRequest",
                        lambda *a, **k: stored.append(json.loads(k["jsonargs"])) or (None, "{}"))
    kb.add_doc("sk", "t", RAW, "alice")
    assert stored[0]["text"] == RAW            # KV copy stays raw
    assert stored[0]["vec_mask"] == "cloud"

    monkeypatch.setattr(kb, "_query_all", lambda *a, **k: stored)
    hits = kb.retrieve("sk", RAW, k=1)
    assert hits and hits[0]["text"] == RAW
    doc_payload, query_payload = sent[0][0], sent[1][0]
    assert doc_payload == query_payload and "alice@corp.com" not in query_payload


def test_list_docs_flags_vectors_from_another_mode(monkeypatch):
    monkeypatch.setattr(emb, "config", lambda sk: _cfg("cloud"))
    rows = [{"doc_id": "a", "vec": "[1]", "vec_mask": "cloud"},
            {"doc_id": "b", "vec": "[1]", "vec_mask": "private"},
            {"doc_id": "c", "vec": "[1]"},       # legacy: embedded raw
            {"doc_id": "d"}]                     # keyword-only
    monkeypatch.setattr(kb, "_query_all", lambda *a, **k: rows)
    stale = {d["doc_id"]: d["vec_stale"] for d in kb.list_docs("sk")}
    assert stale == {"a": 0, "b": 1, "c": 1, "d": 0}


# --- re-embed path (op=reindex / kb_reindex tick) ---------------------------

class _KV:
    """In-memory stand-in for copilot_kvstore.KVStore (query_all honours $ne / $or)."""

    def __init__(self, colls):
        self.colls = colls
        self.saves, self.state = [], {}

    def query_all(self, coll, query=None):
        def match(r, q):
            if "$or" in q:
                return any(match(r, s) for s in q["$or"])
            return all(r.get(k) != c["$ne"] for k, c in q.items())
        return [dict(r) for r in self.colls.get(coll, []) if match(r, query or {})]

    def batch_save(self, coll, docs):
        self.saves.append((coll, len(docs)))
        by_key = {r["_key"]: r for r in self.colls[coll]}
        for d in docs:
            by_key[d["_key"]].clear()
            by_key[d["_key"]].update(d)

    def get(self, coll, key):
        if coll == "copilot_state":
            return self.state.get(key)
        return next((dict(r) for r in self.colls.get(coll, []) if r["_key"] == key), None)

    def upsert(self, coll, key, doc):
        self.state[key] = doc


SIG = "m@emb.example/v1"  # emb.signature(_cfg(...))


def _rows(n, mode=None, prefix="k", sig=SIG):
    """sig=None: a 2.0.7 row (vector stored before vec_sig existed)."""
    out = []
    for i in range(n):
        r = {"_key": f"{prefix}{i}", "_user": "nobody", "doc_id": "d", "text": f"{RAW} {i}", "vec": "[0]",
             "question": f"{RAW} {i}"}  # text: KB chunk field, question: solutions field
        if mode:
            r["vec_mask"] = mode
        if sig:
            r["vec_sig"] = sig
        out.append(r)
    return out


def _cloud_cfg(batch=64):
    return dict(_cfg("cloud"), reindex_batch=batch)


def test_reindex_updates_vectors_and_mode(monkeypatch):
    sent = _capture_posts(monkeypatch)
    kv = _KV({"copilot_kb": _rows(2, "private") + _rows(1, "cloud", "c") + [{"_key": "kw", "text": "x"}],
              "copilot_solutions": [{"_key": "s1", "question": RAW, "vec": "[0]"}]})
    res = kb.reindex("sk", cfg=_cloud_cfg(), kv=kv)
    assert res == {"enabled": True, "mode": "cloud", "reindexed": 4, "remaining": 0, "error": False}
    rows = {r["_key"]: r for r in kv.colls["copilot_kb"]}
    assert rows["k0"]["vec"] == "[1.0, 0.5]" and rows["k0"]["vec_mask"] == "cloud"
    assert rows["k0"]["text"] == f"{RAW} 0" and "_user" not in rows["k0"]   # KV copy stays raw
    assert rows["c0"]["vec"] == "[0]"                                       # current untouched
    assert rows["kw"]["vec"] == "[1.0, 0.5]" and rows["kw"]["vec_mask"] == "cloud"  # vector-less backfilled
    assert kv.colls["copilot_solutions"][0]["vec_mask"] == "cloud"
    assert all("alice@corp.com" not in t for batch in sent for t in batch)  # re-embedded masked


def test_reindex_batches_and_respects_limit(monkeypatch):
    sent = _capture_posts(monkeypatch)
    monkeypatch.setattr(kb, "EMBED_BATCH", 4)
    kv = _KV({"copilot_kb": _rows(10), "copilot_solutions": _rows(3, prefix="s")})
    res = kb.reindex("sk", cfg=_cloud_cfg(batch=6), kv=kv)
    assert [len(b) for b in sent] == [4, 2]
    assert (res["reindexed"], res["remaining"]) == (6, 7)


def test_reindex_stops_on_provider_error(monkeypatch):
    calls = []

    def post(url, headers=None, json=None, timeout=None):
        calls.append(1)
        return type("R", (), {"status_code": 429})()

    monkeypatch.setattr(emb.requests, "post", post)
    kv = _KV({"copilot_kb": _rows(3, "private"), "copilot_solutions": _rows(1, prefix="s")})
    res = kb.reindex("sk", cfg=_cloud_cfg(), kv=kv)
    assert res["error"] and res["reindexed"] == 0 and res["remaining"] == 4
    assert len(calls) == 2 and not kv.saves                  # batch + probe only, nothing written
    assert kb.tick_reindex(kv, "sk", cfg=_cloud_cfg())["error"]
    assert kb.REINDEX_STATE_KEY not in kv.state              # retried next tick


def test_tick_only_touches_stale_then_goes_idle(monkeypatch):
    sent = _capture_posts(monkeypatch)
    kv = _KV({"copilot_kb": _rows(2, "cloud", "c") + _rows(1, "private"), "copilot_solutions": []})
    res = kb.tick_reindex(kv, "sk", cfg=_cloud_cfg())
    assert res["reindexed"] == 1 and kv.saves == [("copilot_kb", 1)] and len(sent) == 1
    assert kv.state[kb.REINDEX_STATE_KEY]["done_mode"] == "cloud"

    def boom(*a, **k):
        raise AssertionError("scanned while idle")

    kv.query_all = boom
    assert kb.tick_reindex(kv, "sk", cfg=_cloud_cfg()) is None


def test_tick_mode_revert_mid_run_reindexes_moved_vectors(monkeypatch):
    _capture_posts(monkeypatch)
    kv = _KV({"copilot_kb": _rows(3, "private"), "copilot_solutions": []})
    kv.state[kb.REINDEX_STATE_KEY] = {"done_mode": "private"}     # finished earlier under private
    assert kb.tick_reindex(kv, "sk", cfg=_cloud_cfg(batch=2))["remaining"] == 1   # partial -> cloud
    res = kb.tick_reindex(kv, "sk", cfg=dict(_cfg("private"), reindex_batch=64))  # reverted
    assert res is not None and res["reindexed"] == 2
    assert all(r["vec_mask"] == "private" for r in kv.colls["copilot_kb"])


def test_tick_noop_when_airgapped_or_disabled(monkeypatch):
    sent = _capture_posts(monkeypatch)
    kv = _KV({"copilot_kb": _rows(3) + _rows(2, "airgapped", "a"), "copilot_solutions": _rows(1, prefix="s")})
    res = kb.tick_reindex(kv, "sk", cfg=dict(_cfg("airgapped"), reindex_batch=64))
    assert res["reindexed"] == 0 and not sent and not kv.saves  # legacy untagged == airgapped
    assert kb.tick_reindex(kv, "sk", cfg=_cloud_cfg(batch=0)) is None
    monkeypatch.setattr(emb, "config", lambda sk: None)
    assert kb.tick_reindex(kv, "sk") is None and not sent


def test_solutions_record_tags_vector_mode(monkeypatch):
    import copilot_solutions as sol
    _capture_posts(monkeypatch)
    monkeypatch.setattr(emb, "config", lambda sk: _cfg("private"))
    monkeypatch.setattr(sol, "_kv_get", lambda sk, key: None)
    saved = {}
    monkeypatch.setattr(sol, "_kv_put", lambda sk, key, doc: saved.update(doc))
    sol.record("sk", "logins for alice@corp.com", "main", "index=main", 3, "u")
    assert saved["vec_mask"] == "private" and saved["vec"] and saved["vec_sig"] == "m@emb.example/v1"


def test_solutions_rank_skips_vectors_from_another_model():
    import copilot_solutions as sol
    cfg = sol.conf({"cooldown_s": "0", "min_score": "0.5"})
    rows = [{"_key": "old", "question": "zzz", "spl": "x", "created_at": 0, "vec": "[1.0, 0.0]", "vec_sig": "old@h"},
            {"_key": "new", "question": "zzz", "spl": "x", "created_at": 0, "vec": "[1.0, 0.0]", "vec_sig": "m@h"}]
    assert [r["_key"] for r in sol.rank("q", rows, [1.0, 0.0], cfg, 1.0, "m@h")] == ["new"]


def test_retrieve_warns_once_per_mode(monkeypatch, caplog):
    _capture_posts(monkeypatch)
    monkeypatch.setattr(emb, "config", lambda sk: _cfg("cloud"))
    monkeypatch.setattr(kb, "_STALE_WARNED", set())
    monkeypatch.setattr(kb, "_query_all", lambda *a, **k: [{"doc_id": "a", "title": "t", "text": RAW,
                                                             "vec": "[1.0, 0.5]", "vec_mask": "private"}])
    with caplog.at_level("WARNING", logger=kb.logger.name):
        for _ in range(3):
            kb.retrieve("sk", RAW, k=1)
    assert sum("different masking mode" in r.message for r in caplog.records) == 1


def test_manual_reindex_works_when_auto_reindex_is_off(monkeypatch):
    _capture_posts(monkeypatch)
    kv = _KV({"copilot_kb": _rows(2), "copilot_solutions": []})
    res = kb.reindex("sk", cfg=_cloud_cfg(batch=0), kv=kv)   # reindex_batch=0: auto off
    assert res["reindexed"] == 2 and res["remaining"] == 0


# --- reindex gaps: race, backfill, usage, poison batch -----------------------

def test_reindex_skips_rows_deleted_or_reuploaded_while_embedding(monkeypatch):
    kv = _KV({"copilot_kb": _rows(3, "private"), "copilot_solutions": []})

    def post(url, headers=None, json=None, timeout=None):
        rows = kv.colls["copilot_kb"]
        rows.pop(0)                                   # k0 deleted meanwhile
        rows[0]["text"] = "re-uploaded"               # k1 changed under us
        return _Resp(len(json["input"]))

    monkeypatch.setattr(emb.requests, "post", post)
    kb.reindex("sk", cfg=_cloud_cfg(), kv=kv)
    rows = {r["_key"]: r for r in kv.colls["copilot_kb"]}
    assert set(rows) == {"k1", "k2"}                  # k0 not resurrected
    assert rows["k1"]["vec"] == "[0]" and rows["k2"]["vec_mask"] == "cloud"


def test_reindex_backfills_missing_vectors_within_batch(monkeypatch):
    _capture_posts(monkeypatch)
    rows = [{"_key": f"n{i}", "doc_id": "d", "text": f"chunk {i}"} for i in range(5)]
    kv = _KV({"copilot_kb": rows + [{"_key": "e", "doc_id": "d", "text": " "}], "copilot_solutions": []})
    res = kb.reindex("sk", cfg=_cloud_cfg(batch=3), kv=kv)
    assert (res["reindexed"], res["remaining"]) == (3, 2)        # bounded; blank text never queued
    assert sum(bool(r.get("vec")) for r in kv.colls["copilot_kb"]) == 3


def test_add_doc_without_vectors_wakes_the_tick(monkeypatch):
    monkeypatch.setattr(emb, "config", lambda sk: _cfg("cloud"))
    monkeypatch.setattr(emb.requests, "post", lambda *a, **k: type("R", (), {"status_code": 500})())
    monkeypatch.setattr(kb.rest, "simpleRequest", lambda *a, **k: (None, "{}"))
    flagged = []
    monkeypatch.setattr(kb, "request_reindex", flagged.append)
    kb.add_doc("sk", "t", "some text", "u")
    assert flagged == ["sk"]


def test_add_doc_with_embeddings_off_still_wakes_the_tick(monkeypatch):
    # Turning embeddings back on later (same masking mode) must backfill this doc.
    monkeypatch.setattr(emb, "config", lambda sk: None)
    monkeypatch.setattr(kb.rest, "simpleRequest", lambda *a, **k: (None, "{}"))
    flagged = []
    monkeypatch.setattr(kb, "request_reindex", flagged.append)
    kb.add_doc("sk", "t", "some text", "u")
    assert flagged == ["sk"]

def test_embed_records_usage_for_the_budget(monkeypatch):
    import copilot_audit
    events = []
    monkeypatch.setattr(copilot_audit, "record", lambda op, user, **f: events.append((op, f)))

    class R(_Resp):
        def json(self):
            return dict(super().json(), usage={"prompt_tokens": 7, "total_tokens": 7})

    monkeypatch.setattr(emb.requests, "post", lambda url, headers=None, json=None, timeout=None: R(1))
    emb.embed("sk", ["hello"], cfg=_cfg("airgapped"))
    _capture_posts(monkeypatch)                                   # no usage block -> estimate
    emb.embed("sk", ["a" * 40, "数据"], cfg=_cfg("airgapped"))
    assert [e[0] for e in events] == ["embeddings", "embeddings"]
    assert events[0][1]["usage"]["total_tokens"] == 7 and events[0][1]["model"] == "m"
    assert events[1][1]["usage"]["total_tokens"] == 12 and events[1][1]["texts"] == 2


def test_embed_clips_overlong_input(monkeypatch):
    sent = _capture_posts(monkeypatch)
    emb.embed("sk", ["x" * 20000], cfg=_cfg("airgapped"))
    emb.embed("sk", ["x" * 20000], cfg=dict(_cfg("airgapped"), max_input_chars=500))
    assert len(sent[0][0]) == emb.MAX_INPUT_CHARS and len(sent[1][0]) == 500


def test_poison_text_is_isolated_and_given_up_on(monkeypatch):
    calls = []

    def post(url, headers=None, json=None, timeout=None):
        calls.append(list(json["input"]))
        if any("POISON" in t for t in json["input"]):
            return type("R", (), {"status_code": 400})()
        return _Resp(len(json["input"]))

    monkeypatch.setattr(emb.requests, "post", post)
    rows = _rows(3, "private")
    rows[1]["text"] = "POISON"
    kv = _KV({"copilot_kb": rows, "copilot_solutions": []})
    res = kb.tick_reindex(kv, "sk", cfg=_cloud_cfg())
    by_key = {r["_key"]: r for r in kv.colls["copilot_kb"]}
    assert not res["error"] and by_key["k0"]["vec_mask"] == by_key["k2"]["vec_mask"] == "cloud"
    assert by_key["k1"]["vec_err"] == {"mode": "cloud", "sig": "m@emb.example/v1", "n": 1}
    assert res["remaining"] == 1
    for _ in range(kb.MAX_EMBED_TRIES - 1):
        kb.tick_reindex(kv, "sk", cfg=_cloud_cfg())
    assert by_key["k1"]["vec_err"]["n"] == kb.MAX_EMBED_TRIES
    assert kv.state[kb.REINDEX_STATE_KEY]["done_mode"] == "cloud"   # tick goes idle
    n = len(calls)
    assert kb.tick_reindex(kv, "sk", cfg=_cloud_cfg()) is None and len(calls) == n


def test_provider_down_marks_nothing(monkeypatch):
    monkeypatch.setattr(emb.requests, "post", lambda *a, **k: type("R", (), {"status_code": 503})())
    kv = _KV({"copilot_kb": _rows(2, "private"), "copilot_solutions": []})
    assert kb.reindex("sk", cfg=_cloud_cfg(), kv=kv)["error"]
    assert not any("vec_err" in r for r in kv.colls["copilot_kb"])


def test_throttle_during_per_item_retry_keeps_good_vectors_and_counts_nothing(monkeypatch):
    calls = []

    def post(url, headers=None, json=None, timeout=None):
        calls.append(list(json["input"]))
        n = len(calls)
        if n == 1:
            return type("R", (), {"status_code": 500})()        # batch fails
        if n == 4:
            return type("R", (), {"status_code": 429})()        # 2nd single throttled
        return _Resp(len(json["input"]))                         # probe, singles + re-probe ok

    monkeypatch.setattr(emb.requests, "post", post)
    kv = _KV({"copilot_kb": _rows(3, "private"), "copilot_solutions": []})
    res = kb.reindex("sk", cfg=_cloud_cfg(), kv=kv)
    assert res["error"] and res["reindexed"] == 1 and len(calls) == 4   # 429: no re-probe, stop
    assert res["remaining"] == 2
    k0, k1, k2 = kv.colls["copilot_kb"]
    assert k0["vec_mask"] == "cloud" and "vec_throttled_ts" in k1 and k2["vec_mask"] == "private"
    assert not any("vec_err" in r for r in kv.colls["copilot_kb"])


def test_embed_checked_classifies_failures(monkeypatch):
    for code, why in ((400, "rejected"), (413, "rejected"), (408, "throttled"), (429, "throttled"),
                      (503, "transient")):
        monkeypatch.setattr(emb.requests, "post", lambda *a, c=code, **k: type("R", (), {"status_code": c})())
        assert emb.embed_checked("sk", ["x"], cfg=_cfg("airgapped")) == (None, why)
        assert emb.embed("sk", ["x"], cfg=_cfg("airgapped")) is None

    def timeout(*a, **k):
        raise emb.requests.exceptions.Timeout("read timed out")
    monkeypatch.setattr(emb.requests, "post", timeout)
    assert emb.embed_checked("sk", ["x"], cfg=_cfg("airgapped")) == (None, "throttled")


def test_reindex_counts_only_written_vectors(monkeypatch):
    def post(url, headers=None, json=None, timeout=None):
        if any("POISON" in t for t in json["input"]):
            return type("R", (), {"status_code": 400})()
        return _Resp(len(json["input"]))

    monkeypatch.setattr(emb.requests, "post", post)
    rows = _rows(3, "private")
    rows[1]["text"] = "POISON"
    kv = _KV({"copilot_kb": rows, "copilot_solutions": []})
    res = kb.reindex("sk", cfg=_cloud_cfg(batch=3), kv=kv)
    assert res["reindexed"] == 2 and res["remaining"] == 1


def test_request_reindex_during_tick_is_not_lost(monkeypatch):
    import copilot_kvstore
    kv = _KV({"copilot_kb": _rows(1, "private"), "copilot_solutions": []})
    monkeypatch.setattr(copilot_kvstore, "KVStore", lambda sk: kv)

    def post(url, headers=None, json=None, timeout=None):
        kb.request_reindex("sk")                    # a row stored un-vectorized mid-run
        return _Resp(len(json["input"]))

    monkeypatch.setattr(emb.requests, "post", post)
    res = kb.tick_reindex(kv, "sk", cfg=_cloud_cfg())
    assert res["reindexed"] == 1 and kv.state[kb.REINDEX_STATE_KEY]["done_mode"] == ""
    _capture_posts(monkeypatch)
    assert kb.tick_reindex(kv, "sk", cfg=_cloud_cfg()) is not None          # rescans
    assert kv.state[kb.REINDEX_STATE_KEY]["done_mode"] == "cloud"


def test_request_reindex_wakes_an_idle_tick(monkeypatch):
    import copilot_kvstore
    sent = _capture_posts(monkeypatch)
    kv = _KV({"copilot_kb": _rows(1, "cloud"), "copilot_solutions": []})
    monkeypatch.setattr(copilot_kvstore, "KVStore", lambda sk: kv)
    kb.tick_reindex(kv, "sk", cfg=_cloud_cfg())
    assert kb.tick_reindex(kv, "sk", cfg=_cloud_cfg()) is None               # idle
    kv.colls["copilot_kb"].append({"_key": "new", "doc_id": "d2", "text": "no vector yet"})
    kb.request_reindex("sk")
    res = kb.tick_reindex(kv, "sk", cfg=_cloud_cfg())
    assert res["reindexed"] == 1 and len(sent) == 1
    assert kv.colls["copilot_kb"][-1]["vec_mask"] == "cloud"


def test_old_marker_schema_rescans_once_after_upgrade(monkeypatch):
    _capture_posts(monkeypatch)
    kv = _KV({"copilot_kb": [{"_key": "kw", "doc_id": "d", "text": "keyword only"}], "copilot_solutions": []})
    kv.state[kb.REINDEX_STATE_KEY] = {"done_mode": "cloud", "ts": 1}         # pre-backfill release
    assert kb.tick_reindex(kv, "sk", cfg=_cloud_cfg())["reindexed"] == 1
    assert kb.tick_reindex(kv, "sk", cfg=_cloud_cfg()) is None


def test_embed_input_cap_rejects_non_positive(monkeypatch):
    sent = _capture_posts(monkeypatch)
    for cap in (0, -5, "junk", None):
        emb.embed("sk", ["x" * 9000], cfg=dict(_cfg("airgapped"), max_input_chars=cap))
    assert all(len(b[0]) == emb.MAX_INPUT_CHARS for b in sent)


def test_solutions_record_requests_reindex_when_embedding_fails(monkeypatch):
    import copilot_solutions as sol
    monkeypatch.setattr(emb.requests, "post", lambda *a, **k: type("R", (), {"status_code": 500})())
    monkeypatch.setattr(emb, "config", lambda sk: _cfg("cloud"))
    monkeypatch.setattr(sol, "_kv_get", lambda sk, key: None)
    saved = {}
    monkeypatch.setattr(sol, "_kv_put", lambda sk, key, doc: saved.update(doc))
    flagged = []
    monkeypatch.setattr(kb, "request_reindex", flagged.append)
    sol.record("sk", "failed logins", "main", "index=main", 3, "u")
    assert flagged == ["sk"] and "vec" not in saved


# --- 5xx for one bad text, usage attribution, embeddings signature ----------

def test_text_answered_with_5xx_is_counted_when_reprobe_succeeds(monkeypatch):
    def post(url, headers=None, json=None, timeout=None):
        if any("POISON" in t for t in json["input"]):
            return type("R", (), {"status_code": 500})()     # provider 500s on the bad text
        return _Resp(len(json["input"]))

    monkeypatch.setattr(emb.requests, "post", post)
    rows = _rows(3, "private")
    rows[0]["text"] = "POISON"                                # first row: would starve the rest
    kv = _KV({"copilot_kb": rows, "copilot_solutions": []})
    res = kb.reindex("sk", cfg=_cloud_cfg(), kv=kv)
    by_key = {r["_key"]: r for r in kv.colls["copilot_kb"]}
    assert not res["error"] and res["reindexed"] == 2 and res["remaining"] == 1
    assert by_key["k0"]["vec_err"]["n"] == 1 and by_key["k2"]["vec_mask"] == "cloud"


def test_single_text_5xx_counted_only_while_provider_answers_probe(monkeypatch):
    state = {"up": True}

    def post(url, headers=None, json=None, timeout=None):
        if json["input"] == ["ping"] and state["up"]:
            return _Resp(1)
        return type("R", (), {"status_code": 502})()

    monkeypatch.setattr(emb.requests, "post", post)
    kv = _KV({"copilot_kb": _rows(1, "private"), "copilot_solutions": []})
    assert not kb.reindex("sk", cfg=_cloud_cfg(), kv=kv)["error"]
    assert kv.colls["copilot_kb"][0]["vec_err"]["n"] == 1
    state["up"] = False                                       # provider down: probe fails too
    assert kb.reindex("sk", cfg=_cloud_cfg(), kv=kv)["error"]
    assert kv.colls["copilot_kb"][0]["vec_err"]["n"] == 1     # not counted


def test_embed_usage_attributed_to_caller(monkeypatch):
    import copilot_audit
    users = []
    monkeypatch.setattr(copilot_audit, "record", lambda op, user, **f: users.append(user))
    _capture_posts(monkeypatch)
    monkeypatch.setattr(emb, "config", lambda sk: _cfg("cloud"))
    monkeypatch.setattr(kb.rest, "simpleRequest", lambda *a, **k: (None, "{}"))
    kb.add_doc("sk", "t", "text", "alice")
    monkeypatch.setattr(kb, "_query_all", lambda *a, **k: [{"doc_id": "a", "text": "text"}])
    kb.retrieve("sk", "text", user="bob")
    kb.reindex("sk", cfg=_cloud_cfg(), kv=_KV({"copilot_kb": _rows(1, "private"), "copilot_solutions": []}))
    assert users == ["alice", "bob", "system"]


def test_signature_is_model_and_endpoint_without_secrets():
    sig = emb.signature({"model": "bge", "base_url": "https://u:secret@h.example:8443/v1/?key=s"})
    assert sig == "bge@h.example:8443/v1" and "secret" not in sig


def test_model_change_reembeds_but_upgrade_adopts_legacy_rows_once(monkeypatch):
    sent = _capture_posts(monkeypatch)
    legacy = _rows(2, "cloud", sig=None)                       # 2.0.7 rows: no vec_sig
    kv = _KV({"copilot_kb": legacy, "copilot_solutions": []})
    kv.state[kb.REINDEX_STATE_KEY] = {"done_mode": "cloud", "v": kb.REINDEX_MARKER_V}   # 2.0.7 marker
    res = kb.tick_reindex(kv, "sk", cfg=_cloud_cfg())
    assert res["reindexed"] == 0 and not sent                  # upgrade: no mass re-embed
    assert kb.tick_reindex(kv, "sk", cfg=_cloud_cfg()) is None  # idle under the same config

    new = dict(_cloud_cfg(), model="m2")
    res = kb.tick_reindex(kv, "sk", cfg=new)                   # model changed -> rescan
    assert res["reindexed"] == 2 and len(sent) == 1
    assert all(r["vec_sig"] == "m2@emb.example/v1" for r in kv.colls["copilot_kb"])
    assert kb.tick_reindex(kv, "sk", cfg=new) is None
    import copilot_kvstore
    monkeypatch.setattr(copilot_kvstore, "KVStore", lambda sk: kv)
    kb.request_reindex("sk")                                  # marker reset keeps the legacy signature
    assert kv.state[kb.LEGACY_SIG_KEY]["sig"] == "m@emb.example/v1"


def test_retrieve_ignores_vectors_from_another_model(monkeypatch):
    _capture_posts(monkeypatch)                                # query vector [1.0, 0.5]
    monkeypatch.setattr(emb, "config", lambda sk: _cfg("cloud"))
    rows = [{"doc_id": "a", "title": "a", "text": "unrelated", "vec": "[1.0, 0.5]", "vec_mask": "cloud",
             "vec_sig": "old@emb.example/v1"},
            {"doc_id": "b", "title": "b", "text": "disk usage", "vec": "[0.0, 1.0]", "vec_mask": "cloud",
             "vec_sig": "m@emb.example/v1"}]
    monkeypatch.setattr(kb, "_query_all", lambda *a, **k: rows)
    hits = kb.retrieve("sk", "disk usage", k=2)
    assert [h["doc_id"] for h in hits] == ["b"]               # a: keyword score 0, not cosine 1.0


def test_throttled_text_is_not_counted_even_when_probe_fits(monkeypatch):
    """TPM limit: the long text gets 429, the one-word probe still fits."""
    def post(url, headers=None, json=None, timeout=None):
        if json["input"] == ["ping"]:
            return _Resp(1)
        return type("R", (), {"status_code": 429})()

    monkeypatch.setattr(emb.requests, "post", post)
    for n in (3, 1):                                          # per-item loop, single-text path
        kv = _KV({"copilot_kb": _rows(n, "private"), "copilot_solutions": []})
        assert kb.reindex("sk", cfg=_cloud_cfg(), kv=kv)["error"]
        assert not any("vec_err" in r for r in kv.colls["copilot_kb"])
        assert "vec_throttled_ts" in kv.colls["copilot_kb"][0]


def test_always_throttled_text_moves_to_the_back(monkeypatch):
    """A slow local model times out on one long text every time: the rest still get embedded."""
    def post(url, headers=None, json=None, timeout=None):
        if any("SLOW" in t for t in json["input"]):
            raise emb.requests.exceptions.Timeout("read timed out")
        return _Resp(len(json["input"]))

    monkeypatch.setattr(emb.requests, "post", post)
    rows = _rows(3, "private")
    rows[0]["text"] = "SLOW"                                  # first in line
    kv = _KV({"copilot_kb": rows, "copilot_solutions": []})
    res = kb.reindex("sk", cfg=_cloud_cfg(), kv=kv)
    assert res["error"] and res["reindexed"] == 0 and res["remaining"] == 3
    assert "vec_throttled_ts" in rows[0] and "vec_err" not in rows[0]
    res = kb.reindex("sk", cfg=_cloud_cfg(), kv=kv)           # k1, k2 first now, k0 last
    assert res["reindexed"] == 2 and res["remaining"] == 1
    assert rows[1]["vec_mask"] == rows[2]["vec_mask"] == "cloud" and "vec_throttled_ts" not in rows[1]
    assert rows[0]["vec_mask"] == "private" and "vec_err" not in rows[0]


def test_single_throttled_text_with_provider_down_marks_nothing(monkeypatch):
    monkeypatch.setattr(emb.requests, "post", lambda *a, **k: type("R", (), {"status_code": 429})())
    kv = _KV({"copilot_kb": _rows(1, "private"), "copilot_solutions": []})
    assert kb.reindex("sk", cfg=_cloud_cfg(), kv=kv)["error"] and not kv.saves


def test_legacy_rows_are_stamped_once_so_a_model_change_is_seen_everywhere(monkeypatch):
    sent = _capture_posts(monkeypatch)
    kv = _KV({"copilot_kb": _rows(2, "cloud", sig=None) + [{"_key": "kw", "doc_id": "d", "text": "x"}],
              "copilot_solutions": _rows(1, "cloud", "s", sig=None)})
    kb.tick_reindex(kv, "sk", cfg=_cloud_cfg(batch=0))         # automatic run off: still stamps
    assert not sent and kv.state[kb.LEGACY_SIG_KEY]["stamped"]
    assert [r.get("vec_sig") for r in kv.colls["copilot_kb"]] == [SIG, SIG, None]   # vector-less untouched
    assert kv.colls["copilot_solutions"][0]["vec_sig"] == SIG and "_user" not in kv.colls["copilot_solutions"][0]

    def boom(*a, **k):
        raise AssertionError("rescanned after stamping")

    kv.query_all = boom
    assert kb._legacy_sig(kv, "m2@emb.example/v1") == SIG     # pinned + stamped: one KV read
    # Same-dimension model change: list_docs / retrieve / rank see a real vec_sig now.
    assert kb._vec_stale(kv.colls["copilot_kb"][0], "cloud", "m2@emb.example/v1")
    import copilot_solutions as sol
    srow = dict(kv.colls["copilot_solutions"][0], vec="[1.0]", created_at=0)
    cfg = sol.conf({"cooldown_s": "0", "min_score": "0.5"})
    assert sol.rank("zzz", [srow], [1.0], cfg, 1.0, SIG)                     # same model: cosine
    assert sol.rank("zzz", [srow], [1.0], cfg, 1.0, "m2@emb.example/v1") == []   # not noise


def test_stamp_pass_does_not_resurrect_or_roll_back_rows_changed_meanwhile(monkeypatch):
    kv = _KV({"copilot_kb": _rows(2, "cloud", sig=None),
              "copilot_solutions": [dict(r, enabled=True) for r in _rows(1, "cloud", "s", sig=None)]})
    scan = kv.query_all

    def query_all(coll, query=None):
        rows = scan(coll, query)
        if coll == "copilot_kb":
            kv.colls[coll] = [r for r in kv.colls[coll] if r["_key"] != "k0"]   # delete_doc meanwhile
        else:
            kv.colls[coll][0]["enabled"] = False                                # solution disabled
        return rows

    kv.query_all = query_all
    kb._legacy_sig(kv, SIG)
    assert [(r["_key"], r["vec_sig"]) for r in kv.colls["copilot_kb"]] == [("k1", SIG)]
    sol = kv.colls["copilot_solutions"][0]
    assert sol["vec_sig"] == SIG and sol["enabled"] is False


def test_legacy_vec_err_counts_under_the_legacy_signature():
    err = {"vec_err": {"mode": "cloud", "n": kb.MAX_EMBED_TRIES}}          # 2.0.7: no sig
    assert kb._fails(err, "cloud", SIG, SIG) == kb.MAX_EMBED_TRIES
    assert kb._fails(err, "cloud", "m2@emb.example/v1", SIG) == 0       # model changed: retried
    assert kb._needs_embed(dict(err, text="t"), "text", "cloud", "m2@emb.example/v1", SIG)


def test_legacy_sig_recorded_by_tick_with_automatic_reindex_off(monkeypatch):
    sent = _capture_posts(monkeypatch)
    kv = _KV({"copilot_kb": _rows(2, "cloud", sig=None), "copilot_solutions": []})   # 2.0.7 rows
    assert kb.tick_reindex(kv, "sk", cfg=_cloud_cfg(batch=0)) is None and not sent
    res = kb.reindex("sk", cfg=dict(_cloud_cfg(batch=0), model="m2"), kv=kv)  # manual, after model change
    assert res["reindexed"] == 2 and all(r["vec_sig"] == "m2@emb.example/v1" for r in kv.colls["copilot_kb"])


def test_settings_save_records_legacy_sig_before_change(monkeypatch):
    import copilot_kvstore
    kv = _KV({})
    monkeypatch.setattr(copilot_kvstore, "KVStore", lambda sk: kv)
    monkeypatch.setattr(emb.entity, "getEntity", lambda *a, **k: {"base_url": "https://emb.example/v1/", "model": "m"})
    monkeypatch.setattr(emb.entity, "setEntity", lambda *a, **k: None)
    monkeypatch.setattr(emb, "_resolve_api_key", lambda sk, k: "")
    emb.save_config("sk", {"model": "m2"})
    assert kv.state[kb.LEGACY_SIG_KEY]["sig"] == "m@emb.example/v1"
