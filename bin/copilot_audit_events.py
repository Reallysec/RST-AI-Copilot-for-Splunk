# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""调用审计读取 —— 服务端聚合 + 分页，给 /audit 页用（Elastic 版 `/api/audit/events` 的等价物）。

审计事件 = `index=_internal sourcetype=copilot:audit`（copilot_audit.record 写的 JSON 行，
KV_MODE=auto 抽字段）。Elastic 版一条 ES 查询带 aggs；Splunk 版拆成四条 oneshot：时间桶、
按动作/结果、按用户、耗时分位，加一条取当前页事件。summary 统计的是**整个筛选窗**，
不是当前页 —— 页面上的调用量曲线 / 动作环图 / 失败率都从它来。

映射到 Elastic 版的 AuditEvent 形状：
    @timestamp ← _time        action ← operation      user ← {username: user}
    duration_ms ← latency_ms  outcome ← error/refused 推出 success|fail
    index ← JSON 里的 index   extra ← 其余全部字段（engine/model/tokens/rating…）

`search(spl, count) -> list[dict]` 注入 → `python copilot_audit_events.py` 离线 demo()。
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Callable, Optional

_BASE = "search index=_internal sourcetype=copilot:audit"
MAX_SIZE = 500

# 事件本体之外、抬到顶层的字段；剩下的进 extra。
_TOP = ("ts", "operation", "user", "latency_ms", "error", "refused", "index")


def _int(v) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


def _float(v) -> Optional[float]:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat().replace("+00:00", "Z")


def parse_ts(v) -> Optional[float]:
    """ISO（含 Z / 偏移）或 epoch 秒 → epoch。空 / 脏 → None。"""
    if v is None or v == "":
        return None
    f = _float(v)
    if f is not None:
        return f
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.timestamp()


def interval_for(from_epoch: float, to_epoch: float) -> tuple[str, int]:
    """桶宽（Splunk span 串 + 秒）。Elastic 版同规则：≤3h 5m，≤48h 1h，否则 1d。"""
    hours = (to_epoch - from_epoch) / 3600
    if hours <= 3:
        return "5m", 300
    if hours <= 48:
        return "1h", 3600
    return "1d", 86400


def _quote(v: str) -> str:
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def build_window(from_epoch: float, to_epoch: float, *, action: str = "", user: str = "",
                 target_index: str = "", outcome: str = "", rating: str = "") -> str:
    """基础搜索段。epoch 内联（ISO 带偏移的串 Splunk 静默不认，copilot_usage 同坑）。
    `index` 是 Splunk 元数据字段，JSON 里的 index 键要经 spath 另起名才能过滤。"""
    spl = f"{_BASE} earliest={int(from_epoch)} latest={int(to_epoch)}"
    if action:
        spl += f" operation={_quote(action)}"
    if user:
        spl += f" user={_quote(user)}"
    if rating:
        spl += f" operation=feedback rating={_quote(rating)}"
    if outcome == "fail":
        spl += " (error=* OR refused=true)"
    elif outcome == "success":
        spl += " NOT error=* NOT refused=true"
    if target_index:
        spl += f" | spath path=index output=target_index | search target_index={_quote(target_index)}"
    return spl


def _empty_summary() -> dict:
    return {"over_time": [], "by_action": [], "by_outcome": [], "by_user": [],
            "duration_p50_ms": None, "duration_p95_ms": None}


def _zero_fill(rows: list, from_epoch: float, to_epoch: float, step: int) -> list:
    """桶按窗口铺满：24h 里只忙了一分钟也要画成一条横过去的线，不是一个点。"""
    got = {}
    for r in rows:
        t = parse_ts(r.get("_time"))  # oneshot JSON 里 _time 是 ISO 串，不是 epoch
        if t is not None:
            got[int(t) // step * step] = (_int(r.get("count")), _int(r.get("failed")))
    out = []
    t = int(from_epoch) // step * step
    end = int(to_epoch)
    while t <= end:
        c, f = got.get(t, (0, 0))
        out.append({"ts": _iso(t), "count": c, "failed": f})
        t += step
    return out


def _to_event(raw: str, epoch) -> dict:
    try:
        src = json.loads(raw) if raw else {}
    except (TypeError, ValueError):
        src = {}
    if not isinstance(src, dict):
        src = {}
    t = parse_ts(epoch)
    err = src.get("error")
    refused = src.get("refused") in (True, "true", "True")
    ev = {
        "@timestamp": _iso(t) if t is not None else src.get("ts"),
        "ts_epoch": t,
        "action": src.get("operation"),
        "user": {"username": src.get("user")} if src.get("user") else None,
        "outcome": "fail" if (err or refused) else "success",
    }
    if src.get("index"):
        ev["index"] = src["index"]
    if src.get("latency_ms") is not None:
        ev["duration_ms"] = _int(src["latency_ms"])
    if err:
        ev["error"] = str(err)[:1000]
    extra = {k: v for k, v in src.items() if k not in _TOP}
    if extra:
        ev["extra"] = extra
    return ev


def query_events(search: Callable[[str, int], list], *, from_epoch: float, to_epoch: float,
                 action: str = "", user: str = "", target_index: str = "", outcome: str = "",
                 rating: str = "", size: int = 50, offset: int = 0) -> dict:
    """返回 {total, events, summary, audit_index, audit_enabled}。任一条搜索失败 → 该块退化为空。"""
    size = max(1, min(MAX_SIZE, _int(size) or 50))
    offset = max(0, _int(offset))
    win = build_window(from_epoch, to_epoch, action=action, user=user, target_index=target_index,
                       outcome=outcome, rating=rating)
    span, step = interval_for(from_epoch, to_epoch)
    summary = _empty_summary()
    total = 0

    try:
        rows = search(f"{win} | eval failed=if(isnotnull(error) OR refused=\"true\", 1, 0) "
                      f"| bin _time span={span} | stats count as count, sum(failed) as failed by _time", 0)
        summary["over_time"] = _zero_fill(rows, from_epoch, to_epoch, step)
        total = sum(b["count"] for b in summary["over_time"])
        failed = sum(b["failed"] for b in summary["over_time"])
        summary["by_outcome"] = [x for x in ({"key": "success", "count": total - failed},
                                             {"key": "fail", "count": failed}) if x["count"] > 0]
    except Exception:
        pass

    try:
        rows = search(f"{win} | stats count by operation | sort -count | head 20", 0)
        summary["by_action"] = [{"key": r.get("operation") or "unknown", "count": _int(r.get("count"))}
                                for r in rows]
    except Exception:
        pass

    try:
        rows = search(f"{win} | stats count by user | sort -count | head 10", 0)
        summary["by_user"] = [{"key": r.get("user") or "unknown", "count": _int(r.get("count"))}
                              for r in rows]
    except Exception:
        pass

    try:
        rows = search(f"{win} latency_ms=* | stats perc50(latency_ms) as p50, perc95(latency_ms) as p95", 0)
        if rows:
            summary["duration_p50_ms"] = _float(rows[0].get("p50"))
            summary["duration_p95_ms"] = _float(rows[0].get("p95"))
    except Exception:
        pass

    events: list = []
    try:
        rows = search(f"{win} | sort -_time | streamstats count as rn "
                      f"| where rn>{offset} AND rn<={offset + size} | table _time _raw", size)
        events = [_to_event(r.get("_raw"), r.get("_time")) for r in rows]
    except Exception:
        pass

    # 差评复审：只在筛「反馈」时把 feedback_reviewed 的最新状态回连到每条上。
    if rating and events:
        try:
            marks = search(f"{_BASE} operation=feedback_reviewed earliest={int(from_epoch)} "
                           f"| stats latest(status) as status by case_key", 0)
            by_key = {m.get("case_key"): m.get("status") for m in marks if m.get("case_key")}
            for ev in events:
                ex = ev.get("extra") or {}
                key = f"{int(ev['ts_epoch']) if ev.get('ts_epoch') is not None else ''}:{ex.get('capability') or ''}:{ex.get('thread_id') or ''}"
                ev["case_key"] = key
                st = by_key.get(key)
                if st in ("reviewed", "ignored"):
                    ev["review_status"] = st
        except Exception:
            pass

    return {"total": total, "events": events, "summary": summary,
            "audit_index": "_internal (copilot:audit)", "audit_enabled": True}


def events(session_key: str, params: dict, *, now_epoch: Optional[float] = None, search=None) -> dict:
    """handler 入口：params 为 GET 查询串（from_ts/to_ts/action/user/target_index/outcome/rating/size/offset）。"""
    now = time.time() if now_epoch is None else now_epoch
    to_epoch = parse_ts(params.get("to_ts")) or now
    from_epoch = parse_ts(params.get("from_ts")) or (to_epoch - 86400)
    if search is None:
        from copilot_schema import oneshot
        search = lambda spl, count=0: oneshot(session_key, spl, count=count)  # noqa: E731
    return query_events(search, from_epoch=from_epoch, to_epoch=to_epoch,
                        action=str(params.get("action") or "")[:64],
                        user=str(params.get("user") or "")[:128],
                        target_index=str(params.get("target_index") or "")[:128],
                        outcome=str(params.get("outcome") or "")[:16],
                        rating=str(params.get("rating") or "")[:8],
                        size=params.get("size"), offset=params.get("offset"))


# --- 离线自检 ----------------------------------------------------------------
def demo() -> None:
    now = datetime(2026, 9, 16, 12, 0, tzinfo=timezone.utc).timestamp()
    t0 = now - 3600

    def fake(spl, count=0):
        if "bin _time" in spl:
            return [{"_time": str(int(now) // 3600 * 3600), "count": "3", "failed": "1"}]
        if "count by operation" in spl:
            return [{"operation": "nl2spl", "count": "2"}, {"operation": "feedback", "count": "1"}]
        if "count by user" in spl:
            return [{"user": "alice", "count": "3"}]
        if "perc50" in spl:
            return [{"p50": "120", "p95": "900"}]
        if "feedback_reviewed" in spl:
            return [{"case_key": f"{int(now)}:nl2spl:t-1", "status": "reviewed"}]
        if "streamstats" in spl:
            return [
                {"_time": str(now), "_raw": json.dumps({"ts": "x", "operation": "feedback", "user": "alice",
                                                        "rating": "down", "capability": "nl2spl", "thread_id": "t-1"})},
                {"_time": str(now - 10), "_raw": json.dumps({"operation": "nl2spl", "user": "alice",
                                                             "latency_ms": 120, "error": "boom", "index": "main"})},
            ]
        return []

    w = build_window(t0, now, action="nl2spl", outcome="fail", target_index="main")
    assert 'operation="nl2spl"' in w and "(error=* OR refused=true)" in w and "spath path=index" in w
    assert "T" not in w.split("earliest=")[1].split(" ")[0]
    assert interval_for(t0, now) == ("5m", 300) and interval_for(now - 7 * 86400, now)[0] == "1d"
    assert parse_ts("2026-09-16T12:00:00Z") == now and parse_ts(str(now)) == now and parse_ts("") is None

    r = query_events(fake, from_epoch=now - 7 * 86400, to_epoch=now, rating="down")
    assert r["total"] == 3 and r["summary"]["by_outcome"] == [{"key": "success", "count": 2}, {"key": "fail", "count": 1}]
    assert len(r["summary"]["over_time"]) == 8, len(r["summary"]["over_time"])  # 7d / 1d 零填
    assert r["summary"]["duration_p95_ms"] == 900.0
    e0, e1 = r["events"]
    assert e0["action"] == "feedback" and e0["review_status"] == "reviewed" and e0["case_key"].endswith(":nl2spl:t-1")
    assert e1["outcome"] == "fail" and e1["error"] == "boom" and e1["duration_ms"] == 120 and e1["index"] == "main"
    assert "index" not in (e1.get("extra") or {}) and e1["user"] == {"username": "alice"}

    def boom(spl, count=0):
        raise RuntimeError("no splunk")
    z = query_events(boom, from_epoch=t0, to_epoch=now)
    assert z["total"] == 0 and z["events"] == [] and z["summary"]["over_time"] == []

    ev = events("SK", {"size": "9999", "offset": "-1"}, now_epoch=now, search=fake)
    assert ev["total"] == 3
    print("copilot_audit_events self-check OK")


if __name__ == "__main__":
    demo()
