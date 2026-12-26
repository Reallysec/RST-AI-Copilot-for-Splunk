# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""差评复审读取 — copilot_feedback_handler 只写不读（把 👍/👎 记为 audit 事件），本模块把差评读回来供复审。

feedback 事件 = `index=_internal sourcetype=copilot:audit operation=feedback`，字段 rating/capability/
thread_id/detail/user/_time（copilot_audit.record 写；见其 docstring：**仅元数据**，不含原始问题/生成输出）。
故复审页能看到「哪个能力被踩、何时、谁、可选 detail 备注、thread_id 供追溯」，**看不到**问题原文/SPL（audit 本就不记，
不同于 Elastic FailedCasesPage 读 yaml 有 dsl/suggested_dsl）。诚实如此。

只读（几个 stats/table 搜索 over audit），无 KV 写 → handler 无 capability.write；应用 RBAC 治理。
镜像 copilot_usage：search 注入 → `python copilot_feedback.py` 离线跑 demo()，不碰 Splunk。
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Callable, Optional

logger = logging.getLogger("rst.feedback")

_AUDIT_BASE = "search index=_internal sourcetype=copilot:audit operation=feedback"
_REVIEWED_BASE = "search index=_internal sourcetype=copilot:audit operation=feedback_reviewed"
_MAX_LIMIT = 500


def case_key(ts, capability: str, thread_id: str) -> str:
    """稳定标识一条反馈（audit 无 UID）。前后端须同构造：ts(epoch 秒串):capability:thread_id。
    复审标记事件按此 key 记状态，读取时回连。"""
    return f"{ts}:{capability or ''}:{thread_id or ''}"


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def _int(v) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


def _clamp_limit(limit) -> int:
    n = _int(limit) or 200
    return max(1, min(_MAX_LIMIT, n))


def _rating_clause(rating: str) -> str:
    # down/up 为精确过滤；其它值（如 all）→ 不加 rating 约束（up+down 都要）。
    if rating == "down":
        return " rating=down"
    if rating == "up":
        return " rating=up"
    return ""


def _window(earliest_epoch: float, latest_epoch: float, rating: str) -> str:
    # 内联 epoch 秒（ISO8601 带 "+00:00" 的串**不**作为内联时间修饰符解析 → 静默 0 命中，
    # 与 copilot_usage 同坑）。rating 走 KV_MODE=auto 抽取字段过滤，同 usage 依赖 total_tokens=*。
    return f'{_AUDIT_BASE}{_rating_clause(rating)} earliest={int(earliest_epoch)} latest={int(latest_epoch)}'


def list_feedback(search: Callable[[str, int], list], earliest_epoch: float, latest_epoch: float,
                  *, rating: str = "down", limit=200) -> dict:
    """`search(spl, count) -> list[dict]`。返回 {total, by_capability, cases, ...}。

    取数不可达 → 空结构（页面永不整体崩，退化为空）。cases 上限 limit（复审队列，非全量导出）。
    ts = epoch 秒串（前端 new Date(ts*1000)）—— 避免 ISO %z 跨浏览器解析歧义。"""
    n = _clamp_limit(limit)
    win = _window(earliest_epoch, latest_epoch, rating)
    out = {"total": 0, "by_capability": [], "cases": [], "capped": False, "limit": n,
           "rating": rating, "period_start": _iso(earliest_epoch), "period_end": _iso(latest_epoch)}

    try:
        tot = search(f"{win} | stats count", 0)
    except Exception:
        return out
    if tot:
        out["total"] = _int(tot[0].get("count"))

    try:
        caps = search(f"{win} | stats count by capability | sort -count | head 30", 0)
        out["by_capability"] = [{"capability": r.get("capability") or "unknown", "count": _int(r.get("count"))}
                                for r in caps]
    except Exception:
        pass

    try:
        rows = search(f"{win} | eval epoch=_time | sort -_time | head {n} "
                      f"| table epoch, user, capability, rating, thread_id, detail", n)
        out["cases"] = [{"ts": r.get("epoch"), "user": r.get("user") or "unknown",
                         "capability": r.get("capability") or "", "rating": r.get("rating") or rating,
                         "thread_id": r.get("thread_id") or "", "detail": r.get("detail") or ""}
                        for r in rows]
    except Exception:
        pass

    # 复审状态：feedback_reviewed 事件按 case_key 记 latest(status)（reviewed/ignored/reset）。
    # 同窗口取——标记时间 >= 反馈时间，故落在 [earliest, latest]。取数失败 → 无状态（cases 照旧显示）。
    status_by_key = {}
    try:
        marks = search(f'{_REVIEWED_BASE} earliest={int(earliest_epoch)} latest={int(latest_epoch)} '
                       f'| stats latest(status) as status by case_key', 0)
        status_by_key = {m.get("case_key"): m.get("status") for m in marks if m.get("case_key")}
    except Exception:
        pass
    for c in out["cases"]:
        st = status_by_key.get(case_key(c["ts"], c["capability"], c["thread_id"]))
        if st in ("reviewed", "ignored"):
            c["status"] = st  # reset/缺失 → 不设 → 前端视为未处理

    out["capped"] = out["total"] > len(out["cases"])
    return out


def overview(session_key: str, *, days=30, rating: str = "down", limit=200,
             now_epoch: Optional[float] = None, search=None) -> dict:
    """面板数据：最近 days 天的差评复审队列。search 可注入离线测。"""
    now = time.time() if now_epoch is None else now_epoch
    start = now - max(1, _int(days) or 30) * 86400
    if search is None:
        from copilot_schema import oneshot
        search = lambda spl, count=0: oneshot(session_key, spl, count=count)  # noqa: E731
    return list_feedback(search, start, now, rating=rating, limit=limit)


# --- 离线自检 ----------------------------------------------------------------
def demo() -> None:
    now = datetime(2026, 7, 13, 5, 0, tzinfo=timezone.utc).timestamp()

    def fake_search(spl, count=0):
        if "operation=feedback_reviewed" in spl:  # 复审标记：case_key -> latest(status)
            return [{"case_key": "1720846800:nl2spl:t-1", "status": "reviewed"}]
        if "stats count by capability" in spl:
            return [{"capability": "nl2spl", "count": "5"}, {"capability": "investigate", "count": "2"}]
        if spl.rstrip().endswith("| stats count"):
            return [{"count": "7"}]
        if "| table epoch" in spl:
            return [{"epoch": "1720846800", "user": "alice", "capability": "nl2spl",
                     "rating": "down", "thread_id": "t-1", "detail": "SPL 语法错"},
                    {"epoch": "1720846700", "user": "bob", "capability": "investigate",
                     "rating": "down", "thread_id": "", "detail": ""}]
        return []

    # 内联 epoch（非 ISO 串）+ rating=down 约束
    w = _window(now - 30 * 86400, now, "down")
    assert "rating=down" in w and "earliest=" in w and "T" not in w.split("earliest=")[1]

    r = list_feedback(fake_search, now - 30 * 86400, now, rating="down", limit=200)
    assert r["total"] == 7, r
    assert r["by_capability"][0] == {"capability": "nl2spl", "count": 5}
    assert len(r["cases"]) == 2 and r["cases"][0]["user"] == "alice"
    assert r["cases"][0]["detail"] == "SPL 语法错" and r["cases"][1]["detail"] == ""
    assert r["capped"] is True  # total 7 > 2 rows returned
    # 复审状态回连：case_key 命中 → status；未命中 → 无 status 键
    assert r["cases"][0].get("status") == "reviewed", r["cases"][0]
    assert "status" not in r["cases"][1], r["cases"][1]
    assert case_key("1720846800", "nl2spl", "t-1") == "1720846800:nl2spl:t-1"

    # rating=all → 无 rating 约束
    assert "rating=" not in _window(now, now, "all")

    # limit 夹取
    assert _clamp_limit("0") == 200 and _clamp_limit("9999") == _MAX_LIMIT and _clamp_limit("50") == 50

    # 取数不可达 → 空结构
    def boom(spl, count=0):
        raise RuntimeError("no splunk")
    e = list_feedback(boom, now, now)
    assert e["total"] == 0 and e["cases"] == [] and e["by_capability"] == []

    # overview 注入 search（days 强制转 int）
    ov = overview("SK", days="7", now_epoch=now, search=fake_search)
    assert ov["total"] == 7 and ov["rating"] == "down"

    print("copilot_feedback self-check OK")


if __name__ == "__main__":
    demo()
