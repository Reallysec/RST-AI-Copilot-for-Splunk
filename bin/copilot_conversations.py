# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Conversation persistence in a Splunk KV store collection
(copilot_conversations). One record = one NL→SPL turn, scoped to a thread_id
and user. Used for multi-turn refine (prior turns injected into the prompt)
and the Conversations page (thread list + replay).

Engine-agnostic: this is plain prompt-context + KV storage, so it works on
both the agentic and requests LLM paths."""

import json
import time

import splunk.rest as rest

from copilot_kvstore import kv_sort
from copilot_syskey import system_key

APP_NAME = "rst_splunk_ai_copilot"
COLLECTION = "copilot_conversations"
MAX_PRIOR_TURNS = 6
MAX_Q_LEN = 2000
MAX_SPL_LEN = 4000

# Rough token budget for injected conversation history. We don't have a real
# tokenizer in the handler runtime, so estimate conservatively (~3 chars/token
# for mixed CJK+latin) and trim oldest turns first so multi-turn refine never
# silently overflows the model's context window.
HISTORY_TOKEN_BUDGET = 1500


def estimate_tokens(text: str) -> int:
    """Cheap, tokenizer-free token estimate. CJK codepoints cost ~1 token each;
    latin ~4 chars/token. A flat len//3 badly under-counts Chinese (a 1500-char
    CJK history would estimate ~500 tokens but really costs ~1500+), letting
    multi-turn refine overflow the model's context the budget exists to bound."""
    if not text:
        return 0
    cjk = 0
    for ch in text:
        o = ord(ch)
        if 0x4E00 <= o <= 0x9FFF or 0x3040 <= o <= 0x30FF or 0xAC00 <= o <= 0xD7A3 or 0x3400 <= o <= 0x4DBF:
            cjk += 1
    latin = len(text) - cjk
    return max(1, cjk + latin // 4)


def _coll_url(suffix=""):
    return f"/servicesNS/nobody/{APP_NAME}/storage/collections/data/{COLLECTION}{suffix}"


def _query(session_key, query: dict, sort=None, limit=200):
    _resp, content = rest.simpleRequest(
        _coll_url(), sessionKey=system_key(session_key), method="GET",
        getargs={"query": json.dumps(query), "limit": str(limit), **({"sort": kv_sort(sort)} if sort else {})},
        raiseAllErrors=True,
    )
    return json.loads(content) if content else []


def save_turn(session_key, thread_id, user, question, spl, confidence=""):
    rec = {
        "thread_id": thread_id,
        "user": user or "unknown",
        "ts": time.time(),
        "question": (question or "")[:MAX_Q_LEN],
        "spl": (spl or "")[:MAX_SPL_LEN],
        "confidence": confidence or "",
    }
    try:
        rest.simpleRequest(
            _coll_url(), sessionKey=system_key(session_key), method="POST",
            jsonargs=json.dumps(rec), raiseAllErrors=True,
        )
    except Exception:
        pass  # persistence must never break generation


def prior_turns(session_key, thread_id, limit=MAX_PRIOR_TURNS, user=None):
    """Return prior turns for a thread, oldest-first, for prompt context."""
    turns, _meta = prior_turns_with_meta(session_key, thread_id, limit=limit, user=user)
    return turns


def prior_turns_with_meta(session_key, thread_id, limit=MAX_PRIOR_TURNS,
                          token_budget=HISTORY_TOKEN_BUDGET, user=None):
    """Like prior_turns but also returns a meta dict describing how history was
    trimmed: {available, used, dropped, truncated}. Trimming is two-stage:
    keep at most `limit` recent turns, then drop oldest turns until the
    estimated token cost fits `token_budget`. Newest turns are always kept.

    When ``user`` is given the query is scoped to that user, so a caller passing
    someone else's ``thread_id`` cannot pull another user's turns into their
    prompt (IDOR) — matching get_thread/list_threads/delete_thread isolation."""
    if not thread_id:
        return [], {"available": 0, "used": 0, "dropped": 0, "truncated": False}
    q = {"thread_id": thread_id}
    if user:
        q["user"] = user
    try:
        rows = _query(session_key, q, sort="-ts", limit=limit * 4)
    except Exception:
        return [], {"available": 0, "used": 0, "dropped": 0, "truncated": False}
    rows = [r for r in rows if isinstance(r, dict)]
    rows.sort(key=lambda r: r.get("ts", 0))
    all_turns = [{"question": r.get("question", ""), "spl": r.get("spl", "")}
                 for r in rows if r.get("question")]  # a troubleshooting turn has no SPL
    available = len(all_turns)

    # Stage 1: cap to the most recent `limit` turns.
    capped = all_turns[-limit:] if limit else all_turns

    # Stage 2: drop oldest until under the token budget (always keep the newest).
    kept: list = []
    used_tokens = 0
    for turn in reversed(capped):  # newest first
        cost = estimate_tokens(turn["question"]) + estimate_tokens(turn["spl"])
        if kept and used_tokens + cost > token_budget:
            break
        kept.append(turn)
        used_tokens += cost
    kept.reverse()  # back to oldest-first for the prompt

    meta = {
        "available": available,
        "used": len(kept),
        "dropped": available - len(kept),
        "truncated": len(kept) < available,
    }
    return kept, meta


def list_threads(session_key, user, limit=200):
    """Aggregate this user's threads: thread_id, turn count, last question, last ts."""
    try:
        rows = _query(session_key, {"user": user}, sort="-ts", limit=limit)
    except Exception:
        return []
    threads = {}
    for r in rows:
        if not isinstance(r, dict):
            continue
        tid = r.get("thread_id")
        if not tid:
            continue
        t = threads.setdefault(tid, {"thread_id": tid, "turns": 0, "last_question": "", "last_ts": 0,
                                     "first_question": "", "first_ts": 0})
        t["turns"] += 1
        ts = r.get("ts", 0)
        if ts >= t["last_ts"]:
            t["last_ts"] = ts
            t["last_question"] = r.get("question", "")
        # 会话列表按第一问命名（Elastic 版的 first_question）—— 追问往往是「再按主机分」。
        if not t["first_ts"] or ts < t["first_ts"]:
            t["first_ts"] = ts
            t["first_question"] = r.get("question", "")
    return sorted(threads.values(), key=lambda x: x["last_ts"], reverse=True)


def get_thread(session_key, thread_id, user, limit=100):
    try:
        rows = _query(session_key, {"thread_id": thread_id, "user": user}, sort="-ts", limit=limit)
    except Exception:
        return []
    rows = [r for r in rows if isinstance(r, dict)]
    rows.sort(key=lambda r: r.get("ts", 0))
    return [
        {
            "ts": r.get("ts", 0),
            "question": r.get("question", ""),
            "spl": r.get("spl", ""),
            "confidence": r.get("confidence", ""),
        }
        for r in rows
    ]


def delete_thread(session_key, thread_id, user):
    try:
        q = json.dumps({"thread_id": thread_id, "user": user})
        rest.simpleRequest(
            _coll_url(), sessionKey=system_key(session_key), method="DELETE",
            getargs={"query": q}, raiseAllErrors=True,
        )
        return True
    except Exception:
        return False
