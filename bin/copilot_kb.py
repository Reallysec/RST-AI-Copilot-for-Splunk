# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Knowledge base (RAG) over a Splunk KV store collection (copilot_kb).

Splunk has no native vector search, so retrieval is keyword-based: documents
are chunked and scored against the query by token overlap (latin words + CJK
characters). Top chunks are fed into the prompt via the "Reference materials:"
hook the prompts already understand. Semantic/embedding retrieval is a future
upgrade; keyword retrieval works natively with zero extra dependencies."""

import json
import logging
import re
import time
import uuid

import splunk.rest as rest

from copilot_syskey import system_key

logger = logging.getLogger(__name__)

APP_NAME = "rst_splunk_ai_copilot"
COLLECTION = "copilot_kb"
CHUNK_CHARS = 600
CHUNK_OVERLAP = 100  # carry-over chars between adjacent slices to preserve context
MAX_CHUNKS_PER_DOC = 150
MAX_DOC_CHARS = 200000

_TOKEN_RE = re.compile(r"[a-z0-9_]{2,}")
_CJK_RE = re.compile(r"[一-鿿]")
_STOP = {"the", "and", "for", "with", "that", "this", "from", "are", "was",
         "近", "的", "了", "和", "在", "是", "有", "个"}


def _coll_url(suffix=""):
    return f"/servicesNS/nobody/{APP_NAME}/storage/collections/data/{COLLECTION}{suffix}"


def _query(session_key, query: dict, limit=2000):
    _resp, content = rest.simpleRequest(
        _coll_url(), sessionKey=system_key(session_key), method="GET",
        getargs={"query": json.dumps(query), "limit": str(limit)},
        raiseAllErrors=True,
    )
    rows = json.loads(content) if content else []
    return [r for r in rows if isinstance(r, dict)]


# Full-corpus pagination. The KV store caps a single GET, so a flat limit=2000
# silently drops everything past the first 2000 chunks (by insertion order) —
# meaning newly-added docs become unretrievable once the corpus grows. We page
# through with skip+limit until exhausted, up to a hard ceiling so a pathological
# corpus can't make one query unbounded. Beyond the ceiling we log what we
# dropped instead of pretending we scanned everything.
_PAGE = 2000
_MAX_SCAN = 50000


def _query_all(session_key, query: dict, max_scan=_MAX_SCAN):
    rows = []
    skip = 0
    while skip < max_scan:
        _resp, content = rest.simpleRequest(
            _coll_url(), sessionKey=system_key(session_key), method="GET",
            getargs={"query": json.dumps(query), "limit": str(_PAGE), "skip": str(skip)},
            raiseAllErrors=True,
        )
        batch = json.loads(content) if content else []
        if not batch:
            break
        rows.extend(r for r in batch if isinstance(r, dict))
        if len(batch) < _PAGE:
            break
        skip += _PAGE
    else:
        logger.warning("copilot_kb: corpus exceeds %d chunks; scan truncated — "
                       "some documents were not considered for retrieval", max_scan)
    return rows


def _tokens(text: str):
    low = (text or "").lower()
    toks = set(t for t in _TOKEN_RE.findall(low) if t not in _STOP)
    toks |= set(c for c in _CJK_RE.findall(text or "") if c not in _STOP)
    return toks


def _chunk(text: str):
    text = text.strip()
    if not text:
        return []
    # Split on blank lines first (paragraph boundaries), then slide a window
    # over any paragraph longer than CHUNK_CHARS with CHUNK_OVERLAP carry-over,
    # so a sentence split across the boundary keeps its lead-in context in the
    # next chunk instead of being severed mid-thought.
    step = max(1, CHUNK_CHARS - CHUNK_OVERLAP)
    paras = re.split(r"\n\s*\n", text)
    chunks = []
    for p in paras:
        p = p.strip()
        if not p:
            continue
        if len(p) <= CHUNK_CHARS:
            chunks.append(p)
        else:
            start = 0
            while start < len(p):
                chunks.append(p[start:start + CHUNK_CHARS])
                if start + CHUNK_CHARS >= len(p):
                    break
                start += step
        if len(chunks) >= MAX_CHUNKS_PER_DOC:
            break
    return chunks[:MAX_CHUNKS_PER_DOC]


def add_doc(session_key, title, text, user, metadata=None):
    """metadata: 任意小 dict（来源/系统/负责人这类标签），每个 chunk 记录都带一份，
    list_docs 从任一 chunk 读回。"""
    text = (text or "")[:MAX_DOC_CHARS]
    chunks = _chunk(text)
    if not chunks:
        return None, 0
    doc_id = uuid.uuid4().hex
    ts = time.time()

    # Semantic upgrade: when embeddings are configured, vectorize every chunk in
    # one batch call so retrieval can rank by meaning. None when disabled — the
    # records then carry no vec and retrieval uses keyword scoring as before.
    vecs = None
    enabled = False
    try:
        import copilot_embeddings
        emb_cfg = copilot_embeddings.config(session_key)   # reused below, not re-read
        enabled = emb_cfg is not None
        vecs = copilot_embeddings.embed(session_key, chunks, cfg=emb_cfg, user=user)
    except Exception as e:
        logger.warning("copilot_kb: embedding lookup raised (%s) — storing doc without vectors",
                       str(e)[:200])
        vecs = None
    if enabled and not vecs:
        # Embeddings ARE configured but produced nothing: this doc is stored
        # keyword-only until the kb_reindex tick backfills it. Say so loudly — a
        # silently mixed corpus degrades retrieval with no visible cause.
        logger.warning("copilot_kb: embeddings enabled but unavailable — doc '%s' (%d chunks) "
                       "stored WITHOUT vectors; the kb_reindex tick backfills them",
                       (title or "未命名")[:80], len(chunks))

    saved = 0
    last_err = None
    for i, ch in enumerate(chunks):
        rec = {"doc_id": doc_id, "title": (title or "未命名")[:200], "chunk_id": i,
               "text": ch, "ts": ts, "user": user or "unknown"}
        if metadata:
            rec["meta"] = metadata
        if vecs and i < len(vecs):
            try:
                import copilot_embeddings
                rec["vec"] = copilot_embeddings.encode_vec(vecs[i])
                # Chunks are embedded masked: remember under which mode, so a
                # later [masking] change can flag these vectors as stale.
                rec["vec_mask"] = emb_cfg.get("mask_mode", "")
                rec["vec_sig"] = copilot_embeddings.signature(emb_cfg)
            except Exception:
                pass
        try:
            rest.simpleRequest(_coll_url(), sessionKey=system_key(session_key), method="POST",
                               jsonargs=json.dumps(rec), raiseAllErrors=True)
            saved += 1
        except Exception as e:
            last_err = e
            logger.error("copilot_kb: chunk %d/%d POST failed: %s", i, len(chunks), e)
    # KV store down -> every chunk failed. Don't report a phantom success; the
    # doc was NOT stored. Surface it so the handler/UI shows the failure.
    if saved == 0:
        raise RuntimeError(f"KB store write failed, no chunks saved: {last_err}")
    if saved < len(chunks):
        logger.warning("copilot_kb: doc %s partially stored (%d/%d chunks)", doc_id, saved, len(chunks))
    if not vecs:
        # Even with embeddings off: a later switch-on under the same mode must
        # not find a stale done marker (the tick idles while embeddings are off).
        request_reindex(session_key)  # after the save, or a tick in between finds nothing
    return doc_id, saved


def _vec_stale(row, mode, sig=None, legacy_sig=None) -> bool:
    """Chunk vector embedded under a different [masking] mode than `mode`
    (untagged legacy vectors were embedded raw == airgapped). Still usable — the
    drift is limited to the masked tokens — and reindex() (op=reindex, or the
    kb_reindex tick job) re-embeds it so query and chunk vectors match again.
    Also stale: embedded by another model / endpoint (vec_sig != sig, see
    copilot_embeddings.signature). A row without vec_sig (stored by 2.0.7)
    counts as `legacy_sig`, or as current when that is not known (see
    _legacy_sig)."""
    if not row.get("vec"):
        return False
    if (row.get("vec_mask") or "airgapped") != mode:
        return True
    return bool(sig) and (row.get("vec_sig") or legacy_sig or sig) != sig


# Re-embed path. Stored text is raw, so a [masking] change only needs the vector
# redone: same row, new vec + vec_mask. Covers every vector store that embeds
# with copilot_embeddings: this collection (manual docs, synced Splunk objects,
# captured corrections — kb_sync skips unchanged objects, so it never would) and
# the solutions library (vector of the question). Rows with NO vector (embedding
# failed at upload, or embeddings were off then) are backfilled the same way.
EMBED_BATCH = 32               # texts per embeddings request
REINDEX_STATE_KEY = "kb_reindex"  # copilot_state: {"done_mode", "sig", "v", "gen"}
LEGACY_SIG_KEY = "kb_legacy_vec_sig"  # copilot_state: {"sig", "stamped"} — see _legacy_sig
STAMP_BATCH = 500              # rows per KV batch_save when stamping (KV caps a batch at 1000)
# Marker schema. Bump when a release widens what reindex() picks up, so a marker
# written by an older release (which skipped those rows) no longer counts as
# done and the tick rescans once. v2: vector-less rows are backfilled too.
REINDEX_MARKER_V = 2
MAX_EMBED_TRIES = 3            # per-text failures (provider otherwise healthy) before giving up on it


def _reindex_targets():
    import copilot_solutions
    return ((COLLECTION, "text"), (copilot_solutions.COLLECTION, "question"))


def request_reindex(session_key):
    """Clear the tick's done marker so the next kb_reindex tick rescans (a row
    was just stored without a vector). The fresh `gen` also tells a tick that is
    running right now not to mark itself done over this request. Best-effort."""
    try:
        from copilot_kvstore import KVStore
        KVStore(session_key).upsert("copilot_state", REINDEX_STATE_KEY, _marker(""))
    except Exception as e:
        logger.warning("copilot_kb: could not flag reindex (%s)", str(e)[:200])


def _marker(done_mode, sig="") -> dict:
    return {"done_mode": done_mode, "sig": sig, "v": REINDEX_MARKER_V, "gen": uuid.uuid4().hex,
            "ts": time.time()}


def _legacy_sig(kv, sig):
    """Signature that rows WITHOUT vec_sig (embedded by 2.0.7, before it was
    stored) are taken to have. Upgrade compat: the first reindex run after the
    upgrade records the config in effect then, i.e. existing vectors are assumed
    to match the current config ONCE — no full re-embed of every install on
    upgrade — and a later model / base_url change re-embeds them like any other
    row. Write-once in its own state key, so request_reindex()'s marker resets
    never clear it. ponytail: wrong only if the embeddings config was changed
    between embedding the old vectors and the upgrade — nothing stored says so.
    Recorded as early as possible: every tick (even with the automatic reindex
    off) and the embeddings settings save, before the new config is written.
    Once pinned, the untagged rows that have a vector are stamped with it (no
    embedding calls), so every later check (retrieve, list_docs, solutions rank,
    the reindex scan) sees a real vec_sig; `stamped` makes that a one-time pass."""
    row = kv.get("copilot_state", LEGACY_SIG_KEY) or {}
    if not row.get("sig"):
        row = {"sig": sig, "ts": time.time()}
        kv.upsert("copilot_state", LEGACY_SIG_KEY, row)
    legacy = row["sig"]
    if not row.get("stamped"):
        for coll, field in _reindex_targets():
            todo = [r for r in kv.query_all(coll, {"vec_sig": {"$ne": legacy}})
                    if r.get("vec") and not r.get("vec_sig")]
            for i in range(0, len(todo), STAMP_BATCH):
                # Re-read each row just before the save (same rule as _fresh_saves):
                # one deleted, re-uploaded, re-embedded or edited (solution toggled)
                # since the scan is skipped or written from its fresh copy, never
                # resurrected or rolled back. ponytail: one GET per row, once per
                # install; still a GET-then-write window, no lock.
                saves = []
                for r in todo[i:i + STAMP_BATCH]:
                    cur = kv.get(coll, r["_key"])
                    if (not cur or cur.get("vec_sig") or cur.get("vec") != r.get("vec")
                            or cur.get(field) != r.get(field) or cur.get("doc_id") != r.get("doc_id")):
                        continue
                    saves.append(dict({k: v for k, v in cur.items() if k != "_user"}, vec_sig=legacy))
                kv.batch_save(coll, saves)
        kv.upsert("copilot_state", LEGACY_SIG_KEY, dict(row, stamped=True))
    return legacy


def remember_legacy_sig(session_key, sig):
    """_legacy_sig() from outside a reindex (embeddings settings save). Best-effort."""
    try:
        from copilot_kvstore import KVStore
        _legacy_sig(KVStore(session_key), sig)
    except Exception as e:
        logger.warning("copilot_kb: could not record legacy vector signature (%s)", str(e)[:200])


def _fails(row, mode, sig=None, legacy_sig=None) -> int:
    """Failed tries under this mode + signature; a 2.0.7 vec_err (no sig) counts
    as `legacy_sig`, like an untagged vector."""
    err = row.get("vec_err") or {}
    if not isinstance(err, dict) or err.get("mode") != mode or err.get("sig", legacy_sig or sig) != sig:
        return 0
    return int(err.get("n") or 0)


def _needs_embed(row, field, mode, sig=None, legacy_sig=None) -> bool:
    """Stale vector, or none at all — unless this text already failed on its
    own MAX_EMBED_TRIES times under this mode + signature (a change retries it)."""
    if not (row.get(field) or "").strip() or _fails(row, mode, sig, legacy_sig) >= MAX_EMBED_TRIES:
        return False
    return not row.get("vec") or _vec_stale(row, mode, sig, legacy_sig)


def _embed_rows(session_key, rows, field, cfg, user=None):
    """One vector (or None) per row; None overall when the provider is failing.
    A failed batch is either the provider (down / 429) or one poison text, which
    would fail the same batch every tick. A one-word probe tells them apart:
    probe fails -> provider, stop; probe ok -> embed one by one so the rest
    proceed and only a text that fails on its own gets None. A text failing
    with 4xx is rejected outright; a transient failure (429 / 5xx / malformed
    body / network) is probed again: probe fails -> the provider, None overall
    so healthy texts are never counted; probe ok -> the text itself (some
    providers answer a bad input with 5xx), counted like a rejection so it can't
    stall every tick at the same row (MAX_EMBED_TRIES bounds a probe that got
    lucky between transient errors). A "throttled" text (408 / 429 / timeout /
    network) is never re-probed or counted: a big request can trip a
    tokens-per-minute limit the tiny probe still fits under, and a slow local
    model can time out on one long text forever. The list then ENDS with
    THROTTLED for that text: the vectors before it are kept, the caller stamps
    it vec_throttled_ts (moving it to the back of the queue) and stops for this
    round; the texts after it are left for the next one."""
    import copilot_embeddings

    def ping():
        return copilot_embeddings.embed(session_key, ["ping"], cfg=cfg, user=user)

    texts = [r.get(field) or "" for r in rows]
    vecs, why = copilot_embeddings.embed_checked(session_key, texts, cfg=cfg, user=user)
    if vecs:
        return vecs
    if not ping():
        return None
    out = []
    for t in texts:
        if len(texts) > 1:
            vec, why = copilot_embeddings.embed_checked(session_key, [t], cfg=cfg, user=user)
        else:
            vec = None  # its own call failed while the probe right after it succeeded
        if not vec and why == "throttled":
            return out + [THROTTLED]
        if not vec and why != "rejected" and len(texts) > 1 and not ping():
            return None  # ponytail: drops this batch's good vectors too; re-embedded next tick
        out.append(vec[0] if vec else None)
    return out


THROTTLED = object()  # _embed_rows: this text was throttled (not counted, see vec_throttled_ts)


def _fresh_saves(kv, coll, field, rows, vecs, mode, sig, legacy_sig=None):
    """Rows to write back, re-read by _key just before the save: a chunk deleted
    or re-uploaded while it was being embedded is skipped instead of resurrected
    (ponytail: narrows the window to one GET, no lock). The fresh copy is what's
    written, so fields changed meanwhile survive."""
    import copilot_embeddings
    out = []
    for r, vec in zip(rows, vecs):
        cur = kv.get(coll, r["_key"])
        if not cur or cur.get(field) != r.get(field) or cur.get("doc_id") != r.get("doc_id"):
            continue
        n = _fails(cur, mode, sig, legacy_sig)
        err = cur.get("vec_err")
        cur = {k: v for k, v in cur.items() if k not in ("_user", "vec_err", "vec_throttled_ts")}
        if vec is THROTTLED:
            cur["vec_throttled_ts"] = time.time()  # uncounted; sorts it behind the rest
            if err:
                cur["vec_err"] = err
        elif vec is None:
            cur["vec_err"] = {"mode": mode, "sig": sig, "n": n + 1}
            logger.warning("copilot_kb: %s/%s rejected by the embeddings provider (try %d/%d)",
                           coll, r["_key"], n + 1, MAX_EMBED_TRIES)
        else:
            cur.update(vec=copilot_embeddings.encode_vec(vec), vec_mask=mode, vec_sig=sig)
        out.append(cur)
    return out


def reindex(session_key, limit=None, cfg=None, kv=None, user="system") -> dict:
    """Re-embed up to `limit` stale or missing vectors (default [embeddings]
    reindex_batch) under the current masking mode + embeddings signature
    (usage billed to `user`; "system" for the tick, like kb_sync), EMBED_BATCH texts per
    request, saving after each request. Stops at the first provider failure
    (HTTP error / 429 / bad response) with error=True — the rest stays stale and
    is retried later. Returns {enabled, mode, reindexed, remaining, error}."""
    import copilot_embeddings
    cfg = cfg or copilot_embeddings.config(session_key)
    if not cfg:
        return {"enabled": False, "reindexed": 0, "remaining": 0, "error": False}
    mode = cfg["mask_mode"]
    sig = copilot_embeddings.signature(cfg)
    budget = int(limit if limit is not None else cfg.get("reindex_batch") or 0)
    if budget <= 0:
        # reindex_batch=0 only turns the AUTOMATIC run off; a manual op=reindex
        # still needs a positive budget or "repeat while remaining > 0" never ends.
        budget = 64
    if kv is None:
        from copilot_kvstore import KVStore
        kv = KVStore(session_key)
    legacy = _legacy_sig(kv, sig)
    used, done, remaining, error = 0, 0, 0, False  # used: texts taken from budget; done: vectors written
    for coll, field in _reindex_targets():
        # $ne narrows the scan server-side (also matches untagged / vector-less
        # rows; the exact check is _needs_embed).
        query = {"$or": [{"vec_mask": {"$ne": mode}}, {"vec_sig": {"$ne": sig}}]}
        stale = [r for r in kv.query_all(coll, query) if _needs_embed(r, field, mode, sig, legacy)]
        # Throttled texts go last (oldest throttle first), so one that times out on
        # every try can't hold up the rows behind it.
        stale.sort(key=lambda r: r.get("vec_throttled_ts") or 0)
        todo = [] if error else stale[:max(0, budget - used)]
        for i in range(0, len(todo), EMBED_BATCH):
            part = todo[i:i + EMBED_BATCH]
            vecs = _embed_rows(session_key, part, field, cfg, user)
            if vecs is None:
                error = True
                break
            saves = _fresh_saves(kv, coll, field, part, vecs, mode, sig, legacy)
            kv.batch_save(coll, saves)
            used += len(vecs)
            done += sum("vec_err" not in d and "vec_throttled_ts" not in d for d in saves)
            # Throttled texts and rejected ones with tries left keep the tick awake.
            remaining += sum("vec_throttled_ts" in d or 0 < _fails(d, mode, sig) < MAX_EMBED_TRIES
                             for d in saves)
            stale = stale[len(vecs):]
            if vecs and vecs[-1] is THROTTLED:
                error = True  # back off until the next round; the texts after it wait
                break
        remaining += len(stale)
    if done or error:
        logger.info("copilot_kb: re-embedded %d vectors under masking '%s' (%d stale left%s)",
                    done, mode, remaining, ", provider error — retry next tick" if error else "")
    return {"enabled": True, "mode": mode, "reindexed": done, "remaining": remaining, "error": error}


def tick_reindex(kv, session_key, cfg=None):
    """copilot_tick job: after a [masking] or embeddings model / base_url change,
    re-embed stale vectors in small batches. Once a run finds nothing left, mode +
    signature are recorded so later ticks cost two KV reads until either changes
    (a 2.0.7 marker has no signature, so the first tick after upgrade rescans)."""
    import copilot_embeddings
    cfg = cfg or copilot_embeddings.config(session_key)
    if not cfg:
        return None
    sig = copilot_embeddings.signature(cfg)
    _legacy_sig(kv, sig)  # before any config change can, even with the automatic run off
    if int(cfg.get("reindex_batch") or 0) <= 0:
        return None
    state = kv.get("copilot_state", REINDEX_STATE_KEY) or {}
    if (state.get("done_mode") == cfg["mask_mode"] and state.get("sig") == sig
            and state.get("v") == REINDEX_MARKER_V):
        return None
    if state.get("done_mode"):
        # A run is starting: drop the old marker first, or a revert to that mode
        # mid-run would skip the vectors this run already moved to the new mode.
        state = _marker("")
        kv.upsert("copilot_state", REINDEX_STATE_KEY, state)
    res = reindex(session_key, cfg=cfg, kv=kv)
    # Mark done only if no request_reindex() landed during the run (it changes
    # gen); otherwise its row may have been missed and the next tick must look.
    # ponytail: re-read then write, no CAS — the window shrinks to one KV round trip.
    if (not res["error"] and not res["remaining"]
            and (kv.get("copilot_state", REINDEX_STATE_KEY) or {}).get("gen") == state.get("gen")):
        kv.upsert("copilot_state", REINDEX_STATE_KEY, _marker(cfg["mask_mode"], sig))
    return res


def _current_vec_tag(session_key):
    """(masking mode, signature) new vectors would be embedded with; None when
    embeddings are off."""
    try:
        import copilot_embeddings
        cfg = copilot_embeddings.config(session_key)
        return (cfg.get("mask_mode"), copilot_embeddings.signature(cfg)) if cfg else None
    except Exception:
        return None


def list_docs(session_key, limit=2000):
    try:
        rows = _query_all(session_key, {})
    except Exception:
        return []
    tag = _current_vec_tag(session_key)
    docs = {}
    for r in rows:
        did = r.get("doc_id")
        if not did:
            continue
        d = docs.setdefault(did, {"doc_id": did, "title": r.get("title", ""), "chunks": 0, "ts": r.get("ts", 0),
                                  "meta": r.get("meta") or {}, "vec_stale": 0})
        d["chunks"] += 1
        if tag and _vec_stale(r, *tag):
            d["vec_stale"] += 1
        d["ts"] = max(d["ts"], r.get("ts", 0))
    return sorted(docs.values(), key=lambda x: x["ts"], reverse=True)


def delete_doc(session_key, doc_id):
    try:
        rest.simpleRequest(_coll_url(), sessionKey=system_key(session_key), method="DELETE",
                           getargs={"query": json.dumps({"doc_id": doc_id})}, raiseAllErrors=True)
        return True
    except Exception:
        return False


def delete_by_source(session_key, source):
    """Remove every chunk whose meta.source == source (e.g. one click to drop
    all synced Splunk objects). Returns True on success."""
    try:
        rest.simpleRequest(_coll_url(), sessionKey=system_key(session_key), method="DELETE",
                           getargs={"query": json.dumps({"meta.source": source})}, raiseAllErrors=True)
        return True
    except Exception:
        return False


def _keyword_score(qtok, text) -> float:
    """Normalized keyword overlap in [0, ~1] so it's comparable to cosine."""
    ctok = _tokens(text)
    if not ctok:
        return 0.0
    overlap = qtok & ctok
    if not overlap:
        return 0.0
    return len(overlap) / max(1, len(qtok))


_STALE_WARNED: set = set()


def retrieve(session_key, query, k=3, user=None):
    """Return up to k {title, text, score} chunks most relevant to the query.

    Semantic when embeddings are enabled (cosine over chunk vectors, paraphrase-
    tolerant); keyword overlap otherwise, or for any chunk lacking a vector.
    Mixed corpora (some chunks vectorized, some not) are scored on a common
    normalized scale and merged. `user`: who the query embedding is billed to."""
    qtok = _tokens(query)
    try:
        rows = _query_all(session_key, {})  # full corpus, not just the first 2000 chunks
    except Exception:
        return []
    if not rows:
        return []

    # Try semantic: embed the query once; score vec'd rows by cosine.
    qvec = None
    emb_cfg = None
    qsig = None
    try:
        import copilot_embeddings
        emb_cfg = copilot_embeddings.config(session_key)
        embedded = copilot_embeddings.embed(session_key, [query], cfg=emb_cfg, user=user) if emb_cfg else None
        qvec = embedded[0] if embedded else None
        qsig = copilot_embeddings.signature(emb_cfg) if emb_cfg else None
    except Exception:
        qvec = None
    if qvec is not None and emb_cfg.get("mask_mode") not in _STALE_WARNED:
        stale = sum(1 for r in rows if _vec_stale(r, emb_cfg.get("mask_mode")))
        if stale:
            # ponytail: once per mode per (pooled, reused) handler process, not per query.
            _STALE_WARNED.add(emb_cfg.get("mask_mode"))
            logger.warning("copilot_kb: %d chunks were embedded under a different masking mode than "
                           "the current '%s' — retrieval still uses them; the kb_reindex tick job "
                           "re-embeds them in batches (list shows vec_stale per doc)",
                           stale, emb_cfg.get("mask_mode"))

    if qvec is None and not qtok:
        return []

    scored = []
    for r in rows:
        score = 0.0
        if qvec is not None:
            import copilot_embeddings
            rvec = copilot_embeddings.decode_vec(r.get("vec", ""))
            # A dim mismatch (embedding model changed since this chunk was stored)
            # makes cosine return 0.0 — indistinguishable from "unrelated". Treat
            # it as "no usable vector" and fall back to keywords, honoring the
            # keyword-fallback promise instead of silently dropping the chunk.
            # Same for a vector from another model / endpoint with equal dims:
            # its cosine is noise until the tick re-embeds it.
            if rvec is not None and len(rvec) == len(qvec) and (r.get("vec_sig") or qsig) == qsig:
                score = copilot_embeddings.cosine(qvec, rvec)
            else:
                score = _keyword_score(qtok, r.get("text", "")) if qtok else 0.0
        else:
            score = _keyword_score(qtok, r.get("text", ""))
        if score > 0:
            scored.append((score, r))

    scored.sort(key=lambda x: x[0], reverse=True)
    return [{"title": r.get("title", ""), "text": r.get("text", ""), "score": round(s, 3),
             "doc_id": r.get("doc_id"), "chunk_id": r.get("chunk_id"), "meta": r.get("meta") or {}}
            for s, r in scored[:k]]


OBJECT_SOURCE = "splunk_object"


def reference_block(hits, mode) -> str:
    """Format retrieved chunks as a 'Reference materials:' prompt prefix.

    Hits synced from this instance's own objects (lookups / macros / data
    models / saved searches, meta.source == OBJECT_SOURCE) are listed under a
    separate heading that tells the model to USE them — a lookup that exists
    here beats a guessed field name every time. Manual runbook hits keep the
    softer "供参考" wording.

    This block goes to the LLM, so title + text are masked per `mode` here (the
    one outbound boundary); hits / kb_references shown in the UI stay raw."""
    if not hits:
        return ""
    from copilot_masking import mask_text
    hits = [dict(h, title=mask_text(h.get("title", ""), mode), text=mask_text(h.get("text", ""), mode))
            for h in hits]
    objs = [h for h in hits if (h.get("meta") or {}).get("source") == OBJECT_SOURCE]
    docs = [h for h in hits if h not in objs]
    lines = ["Reference materials:"]
    if objs:
        lines.append("本实例已有的 Splunk 对象（真实存在，写 SPL 时优先直接使用这些 lookup / 宏 / 数据模型 / 事件类型，而不是猜字段名）:")
        lines += [f"- [{h['title']}] {h['text']}" for h in objs]
    if docs:
        lines.append("客户知识库（供参考,不要照抄）:")
        lines += [f"- [{h['title']}] {h['text']}" for h in docs]
    return "\n".join(lines) + "\n\n"
