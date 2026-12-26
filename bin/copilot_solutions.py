# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Solutions store — validated (question, index, SPL) examples as few-shot.

Ported from the Elastic edition `backend/solutions.py`, storage swapped to the KV collection
`copilot_solutions`. The loop: a question produced an SPL that returned rows →
remember it; the next similar question for the same index gets that SPL as a
worked example in the prompt. The library accumulates on its own at a customer
site, nobody curates it.

Signals that retire an example (callers wire them): thumbs-down → `demote`;
the operator can also disable / delete rows from the KB page.

Retrieval: cosine over the stored question vector when embeddings are on,
character-bigram Dice otherwise (CJK has no whitespace to tokenize on). Both
thresholds sit in copilot.conf `[solutions]`. A freshly recorded example is
excluded for `cooldown_s` — it has not yet been "tested" by the absence of an
immediate re-ask.

Pure parts (`normalize`, `doc_key`, `cheap_similarity`, `rank`, `examples_block`)
carry `demo()`; the KV I/O goes through the four small helpers at the top so
tests monkeypatch them.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import time

from copilot_syskey import system_key

logger = logging.getLogger(__name__)

APP_NAME = "rst_splunk_ai_copilot"
COLLECTION = "copilot_solutions"
DEFAULTS = {"min_score": 0.78, "min_sim": 0.25, "cooldown_s": 300, "top_k": 3, "max_examples": 3}
MAX_SPL = 4000
MAX_QUESTION = 500

_WS = re.compile(r"\s+")
_PUNCT = re.compile(r"[，。！？、,.!?;；:：\"'“”‘’()（）\[\]【】]")


def _coll_url(suffix=""):
    return f"/servicesNS/nobody/{APP_NAME}/storage/collections/data/{COLLECTION}{suffix}"


def _kv_query(session_key, query: dict, limit=2000) -> list:
    import splunk.rest as rest
    _r, content = rest.simpleRequest(_coll_url(), sessionKey=system_key(session_key), method="GET",
                                     getargs={"query": json.dumps(query), "limit": str(limit)},
                                     raiseAllErrors=True)
    rows = json.loads(content) if content else []
    return [r for r in rows if isinstance(r, dict)]


def _kv_get(session_key, key: str) -> dict | None:
    import splunk.rest as rest
    try:
        _r, content = rest.simpleRequest(_coll_url("/" + key), sessionKey=system_key(session_key), method="GET",
                                         raiseAllErrors=True)
        return json.loads(content) if content else None
    except Exception:
        return None


def _kv_put(session_key, key: str, doc: dict) -> None:
    import splunk.rest as rest
    body = dict(doc, _key=key)
    try:
        rest.simpleRequest(_coll_url("/" + key), sessionKey=system_key(session_key), method="POST",
                           jsonargs=json.dumps(body), raiseAllErrors=True)
    except Exception:
        # /<key> POST is an update; a missing row 404s → insert via the collection root.
        rest.simpleRequest(_coll_url(), sessionKey=system_key(session_key), method="POST",
                           jsonargs=json.dumps(body), raiseAllErrors=True)


def _kv_delete(session_key, key: str) -> None:
    import splunk.rest as rest
    rest.simpleRequest(_coll_url("/" + key), sessionKey=system_key(session_key), method="DELETE", raiseAllErrors=True)


# ── pure ────────────────────────────────────────────────────────────────────

def conf(raw: dict | None) -> dict:
    out = dict(DEFAULTS)
    for k, default in DEFAULTS.items():
        v = (raw or {}).get(k)
        if v in (None, ""):
            continue
        try:
            out[k] = type(default)(float(v))
        except (TypeError, ValueError):
            logger.warning("[solutions] %s=%r is not a number; using %r", k, v, default)
    return out


def normalize(question: str) -> str:
    # Whitespace is dropped entirely: "最近 30 天" and "最近30天" are the same ask,
    # and English words still keep their own bigrams.
    q = _PUNCT.sub("", (question or "").strip().lower())
    return _WS.sub("", q)


def doc_key(user: str, index: str, question: str) -> str:
    """Deterministic id: the same (owner, index, question) overwrites instead of
    piling up. SPL is deliberately NOT part of the key — a re-ask that produced a
    better query should replace the old one, not sit beside it."""
    raw = f"{user or ''}|{index or ''}|{normalize(question)}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:32]


def _bigrams(s: str) -> set:
    s = normalize(s)
    if len(s) < 2:
        return {s} if s else set()
    return {s[i:i + 2] for i in range(len(s) - 1)}


def cheap_similarity(a: str, b: str) -> float:
    """Embedding-free 0..1: character-bigram Dice. Catches rephrasings that share
    substrings even when particles / word order differ."""
    ga, gb = _bigrams(a), _bigrams(b)
    if not ga or not gb:
        return 0.0
    return 2.0 * len(ga & gb) / (len(ga) + len(gb))


def rank(question: str, rows: list, qvec, cfg: dict, now: float, qsig: str | None = None) -> list:
    """Score candidate rows against the question and keep the ones worth showing.

    `qvec` None → bigram path with `min_sim`; else cosine with `min_score`, and a
    row without a usable vector falls back to bigrams (mixed corpora happen when
    embeddings were switched on halfway). A vector from another embeddings model /
    endpoint than `qsig` (copilot_embeddings.signature) is not usable either."""
    cutoff = now - cfg["cooldown_s"]
    out = []
    for r in rows:
        if r.get("rejected") or r.get("enabled") is False:
            continue
        if float(r.get("created_at") or 0) > cutoff:
            continue
        score, how = 0.0, "sim"
        if qvec is not None and r.get("vec") and (not qsig or r.get("vec_sig", qsig) == qsig):
            try:
                import copilot_embeddings
                rvec = copilot_embeddings.decode_vec(r["vec"])
                if rvec is not None and len(rvec) == len(qvec):
                    score, how = copilot_embeddings.cosine(qvec, rvec), "cos"
            except Exception:
                score, how = 0.0, "sim"
        if how == "sim":
            score = cheap_similarity(question, r.get("question") or "")
        floor = cfg["min_score"] if how == "cos" else cfg["min_sim"]
        if score >= floor:
            out.append(dict(r, score=round(score, 3)))
    out.sort(key=lambda x: x["score"], reverse=True)
    return out[: int(cfg["top_k"])]


def examples_block(examples: list) -> str:
    """Prompt prefix — the Elastic edition's few-shot wording, SPL instead of DSL."""
    if not examples:
        return ""
    lines = ["以下是本实例上**已验证有结果**的相似问题及其 SPL（真实跑出过数据，优先参考它们的 "
             "index / 字段名 / 查询结构；问题不同的部分按当前问题改写）:"]
    for i, ex in enumerate(examples, 1):
        lines.append(f"[示例 {i}] 问题: {ex.get('question', '')}")
        if ex.get("index"):
            lines.append(f"         index: {ex['index']}")
        lines.append(f"         SPL: {(ex.get('spl') or '')[:600]}")
    return "\n".join(lines) + "\n\n"


# ── I/O ─────────────────────────────────────────────────────────────────────

def _embed_one(session_key, text: str, cfg: dict | None = None, user=None):
    try:
        import copilot_embeddings
        vecs = copilot_embeddings.embed(session_key, [text], cfg=cfg, user=user)
        return vecs[0] if vecs else None
    except Exception as e:  # noqa: BLE001
        logger.warning("copilot_solutions: embed failed (%s) — keyword path", str(e)[:120])
        return None


def _emb_cfg(session_key):
    try:
        import copilot_embeddings
        return copilot_embeddings.config(session_key)
    except Exception:  # noqa: BLE001
        return None


def record(session_key, question: str, index: str, spl: str, hits: int, user: str,
           sourcetype: str = "", confidence: str = "") -> str | None:
    """Store a proven example. hits <= 0 → nothing to remember. Returns the key."""
    question = (question or "").strip()[:MAX_QUESTION]
    spl = (spl or "").strip()[:MAX_SPL]
    if not question or not spl or int(hits or 0) <= 0:
        return None
    key = doc_key(user, index or "", question)
    now = time.time()
    prev = _kv_get(session_key, key) or {}
    doc = {
        "question": question, "index": index or "", "sourcetype": sourcetype or "",
        "spl": spl, "confidence": confidence or "", "hits": int(hits), "user": user or "unknown",
        "created_at": now, "last_used": prev.get("last_used") or 0,
        "use_count": int(prev.get("use_count") or 0),
        "rejected": False, "reject_reason": "", "enabled": prev.get("enabled", True),
    }
    cfg = _emb_cfg(session_key)
    vec = _embed_one(session_key, question, cfg, user) if cfg else None
    if vec:
        import copilot_embeddings
        doc["vec"] = copilot_embeddings.encode_vec(vec)
        # Question is embedded masked: the mode lets copilot_kb.reindex redo it
        # after a [masking] change (same rule as KB chunks).
        doc["vec_mask"] = cfg.get("mask_mode", "")
        doc["vec_sig"] = copilot_embeddings.signature(cfg)
    _kv_put(session_key, key, doc)
    if not vec:  # also with embeddings off, so a later switch-on backfills it
        import copilot_kb
        copilot_kb.request_reindex(session_key)  # kb_reindex tick backfills the vector
    logger.info("copilot_solutions: recorded %s (index=%s hits=%s)", key, index, hits)
    return key


def similar(session_key, question: str, index: str, user: str, raw_conf: dict | None = None) -> list:
    """Worked examples for this question. Best-effort: any failure → []."""
    if not question or not question.strip():
        return []
    cfg = conf(raw_conf)
    try:
        # Same index always qualifies; unscoped questions (index="") match unscoped rows.
        rows = _kv_query(session_key, {"index": index or ""})
    except Exception as e:  # noqa: BLE001
        logger.warning("copilot_solutions: query failed (%s)", str(e)[:120])
        return []
    if not rows:
        return []
    qvec, qsig = None, None
    if any(r.get("vec") for r in rows):
        emb_cfg = _emb_cfg(session_key)
        qvec = _embed_one(session_key, question, emb_cfg, user) if emb_cfg else None
        if qvec is not None:
            import copilot_embeddings
            qsig = copilot_embeddings.signature(emb_cfg)
    picked = rank(question, rows, qvec, cfg, time.time(), qsig)
    for r in picked:
        try:
            _kv_put(session_key, r["_key"], {k: v for k, v in r.items() if k not in ("_key", "score", "_user")}
                    | {"last_used": time.time(), "use_count": int(r.get("use_count") or 0) + 1})
        except Exception:
            pass
    return [{"question": r.get("question"), "index": r.get("index"), "spl": r.get("spl"),
             "score": r["score"], "key": r.get("_key")} for r in picked]


def demote(session_key, question: str, index: str, user: str, reason: str) -> int:
    """Thumbs-down: retire the example for (owner, index, question). 1 if a row
    was updated, 0 if none existed."""
    key = doc_key(user, index or "", question or "")
    row = _kv_get(session_key, key)
    if not row:
        return 0
    row = {k: v for k, v in row.items() if k not in ("_key", "_user")}
    row.update(rejected=True, reject_reason=(reason or "")[:200])
    _kv_put(session_key, key, row)
    return 1


def list_all(session_key, limit=500) -> list:
    try:
        rows = _kv_query(session_key, {}, limit=limit)
    except Exception as e:  # noqa: BLE001
        logger.warning("copilot_solutions: list failed (%s)", str(e)[:120])
        return []
    out = []
    for r in rows:
        out.append({"key": r.get("_key"), "question": r.get("question"), "index": r.get("index"),
                    "sourcetype": r.get("sourcetype"), "spl": r.get("spl"), "confidence": r.get("confidence"),
                    "hits": r.get("hits"), "user": r.get("user"), "created_at": r.get("created_at"),
                    "last_used": r.get("last_used"), "use_count": r.get("use_count") or 0,
                    "enabled": (r.get("enabled", True) is not False) and not r.get("rejected"),
                    "reject_reason": r.get("reject_reason") or ""})
    out.sort(key=lambda x: (x["last_used"] or 0, x["created_at"] or 0), reverse=True)
    return out


def set_enabled(session_key, key: str, enabled: bool) -> bool:
    row = _kv_get(session_key, key)
    if not row:
        return False
    row = {k: v for k, v in row.items() if k not in ("_key", "_user")}
    row["enabled"] = bool(enabled)
    if enabled:
        row["rejected"], row["reject_reason"] = False, ""
    _kv_put(session_key, key, row)
    return True


def delete(session_key, key: str) -> bool:
    try:
        _kv_delete(session_key, key)
        return True
    except Exception:
        return False


def demo():
    cfg = conf({"min_sim": "0.25", "cooldown_s": "300"})
    assert doc_key("u", "main", "最近 30 天登录失败") == doc_key("u", "main", "最近30天登录失败。")
    assert cheap_similarity("最近 30 天登录失败的事件", "近30天登录失败事件") > 0.5
    assert cheap_similarity("最近 30 天登录失败的事件", "磁盘使用率最高的主机") < 0.2
    now = 1000.0
    rows = [
        {"_key": "a", "question": "最近30天登录失败事件", "spl": "index=main", "created_at": 1},
        {"_key": "b", "question": "磁盘使用率最高的主机", "spl": "index=os", "created_at": 1},
        {"_key": "c", "question": "最近30天登录失败的账号", "spl": "index=main", "created_at": now},  # cooldown
        {"_key": "d", "question": "最近30天登录失败", "spl": "x", "created_at": 1, "rejected": True},
    ]
    got = rank("最近 30 天登录失败的事件", rows, None, cfg, now)
    assert [r["_key"] for r in got] == ["a"], got
    assert "示例 1" in examples_block(got)
    assert examples_block([]) == ""
    print("copilot_solutions demo OK")


if __name__ == "__main__":
    demo()
