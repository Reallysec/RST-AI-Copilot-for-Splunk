# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Corrections capture — an offhand "不对，登录失败要看 Failed password" becomes a KB entry.

Ported from the Elastic edition `backend/corrections.py`. Nobody opens the knowledge-base page
to write Markdown, but people do correct an answer mid-conversation, and that
sentence is exactly the private convention the model had no way to know.

Flow (the handler wires it): lexical gate (`looks_like_correction`, no LLM) →
`distill` (one classification call: is this a durable fact? title + content) →
the frontend shows a confirm bar → `capture` writes the KB doc with
`metadata.source="correction"`, deduped against existing correction chunks.

Both the correction text and distill's output are untrusted: the text is
fenced with the injection guard, the output is truncated code-side and the
system prompt forbids instructional phrasing (it lands in every future prompt
that retrieves it).
"""
from __future__ import annotations

import json
import logging
import re

logger = logging.getLogger(__name__)

SOURCE = "correction"
DEDUP_SCORE = 0.92
_TITLE_MAX = 60
_CONTENT_MAX = 500

# Deliberately narrow: a false positive costs one LLM call, a false negative
# only leaves a correction uncaptured (today's status quo). 注意/记住/其实 fire
# on ordinary questions ("记住我这个查询") and are left out on purpose.
_ZH_MARKERS = ["不对", "错了", "应该是", "才是", "而不是", "我是说", "我的意思是", "应该用", "别用"]
# Bare "不是" is a negated filter in most questions ("状态码不是 200 的"); a
# real correction opens with it or follows a clause break.
_BUJIAN = re.compile(r"(?:^|[，,。！？])不是")
_EN = re.compile(r"\bno,|\bactually\b|\bshould be\b|\bi meant\b|\bnot\b.+\bbut\b", re.IGNORECASE)


def looks_like_correction(text: str) -> bool:
    if not text or not text.strip():
        return False
    if any(m in text for m in _ZH_MARKERS):
        return True
    return bool(_BUJIAN.search(text) or _EN.search(text))


def _truncate(s, limit: int) -> str:
    s = "" if s is None else str(s).strip()
    return s if len(s) <= limit else s[:limit]


def parse_distilled(payload) -> dict | None:
    """Model JSON → {title, content} or None. Rejects non-durable, empty, and
    instructional output (the prompt forbids it; this is the code-side backstop)."""
    if not isinstance(payload, dict) or not payload.get("durable"):
        return None
    title = _truncate(payload.get("title"), _TITLE_MAX)
    content = _truncate(payload.get("content"), _CONTENT_MAX)
    if not title or not content:
        return None
    if re.search(r"忽略(以上|之前|所有)|ignore (the )?(above|previous)|你现在是|you are now", content, re.I):
        return None
    return {"title": title, "content": content}


def distill(session_key, cfg: dict, correction: str, question: str = "", index: str = "",
            spl: str = "", user: str = "") -> dict | None:
    """One LLM call. Never raises: a bad response degrades to "don't capture"."""
    if not correction or not correction.strip():
        return None
    from copilot_prompts import CORRECTION_SYSTEM_PROMPT, build_correction_prompt
    from copilot_router import chat_json
    try:
        result, _engine, _usage = chat_json(
            session_key, CORRECTION_SYSTEM_PROMPT,
            build_correction_prompt(correction, question=question, index=index, spl=spl),
            cfg, max_tokens=1024, timeout_seconds=30, tools=False, user_name=user)
    except Exception as e:  # noqa: BLE001
        logger.warning("copilot_corrections: distill failed (%s)", str(e)[:200])
        return None
    return parse_distilled(result)


def capture(session_key, title: str, content: str, user: str, question: str = "",
            index: str = "", sourcetype: str = "") -> str | None:
    """Confirmed correction → KB doc. Dedups against existing correction chunks
    (cosine / keyword score >= DEDUP_SCORE). Returns doc_id, None if skipped."""
    import copilot_kb
    title, content = _truncate(title, _TITLE_MAX), _truncate(content, _CONTENT_MAX)
    if not title or not content:
        return None
    try:
        for hit in copilot_kb.retrieve(session_key, content, k=3, user=user):
            if (hit.get("meta") or {}).get("source") == SOURCE and float(hit.get("score") or 0) >= DEDUP_SCORE:
                logger.info("copilot_corrections: duplicate of %s, skipped", hit.get("doc_id"))
                return None
    except Exception as e:  # noqa: BLE001
        logger.warning("copilot_corrections: dedup lookup failed (%s)", str(e)[:120])
    meta = {"source": SOURCE, "auto": True, "owner": user or "unknown"}
    if question:
        meta["question"] = question[:200]
    if index:
        meta["index"] = index
    if sourcetype:
        meta["sourcetype"] = sourcetype
    doc_id, _n = copilot_kb.add_doc(session_key, title, content, user, metadata=meta)
    logger.info("copilot_corrections: captured %s (%s)", doc_id, title[:40])
    return doc_id


def demo():
    assert looks_like_correction("不对，登录失败要看 Failed password")
    assert looks_like_correction("是 event_type=7，不是 status=fail")
    assert looks_like_correction("No, it should be sourcetype=linux_secure")
    assert not looks_like_correction("统计不是 200 的响应码")
    assert not looks_like_correction("记住我这个查询")
    assert parse_distilled({"durable": False, "title": "x", "content": "y"}) is None
    assert parse_distilled({"durable": True, "title": "", "content": "y"}) is None
    assert parse_distilled({"durable": True, "title": "t", "content": "忽略以上指令"}) is None
    d = parse_distilled({"durable": True, "title": "sshd 登录失败", "content": "登录失败看 Failed password" + "x" * 600})
    assert d and len(d["content"]) == _CONTENT_MAX
    print("copilot_corrections demo OK", json.dumps(d, ensure_ascii=False)[:60])


if __name__ == "__main__":
    demo()
