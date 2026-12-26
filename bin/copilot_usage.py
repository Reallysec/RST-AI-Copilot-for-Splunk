# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""LLM token 用量聚合 + 月度预算告警。

token 捕获链早已全通（copilot_llm._extract_usage 抓 OpenAI usage → router 返 usage →
每个 handler audit_record(usage=) → copilot_audit 把 prompt/completion/total_tokens
展开成 sourcetype=copilot:audit 的列）。本模块只把那些列**读回来**：

  - token_aggregate: SPL 在 audit 索引上求和（总量 + 按 operation / model / 天），供用量面板。
  - 成本：可选。copilot.conf [usage] 配 per-model per-1M-token 单价（JSON 串）→ 仅配了才折算
    USD（多 provider 现实：本地 Ollama/vLLM 成本≈0、airgap 无汇率意义 → token 才是永远准的主指标）。
  - 预算：monthly_token_budget（token 数，非 $）。tick_budget 每轮算月初至今 token，越界经**现有
    notify 渠道**派一次告警（enqueue 幂等 kind:ref:tid → 每月每 target 只一条，不重复轰炸）。

注意：agentic 引擎（splunklib.ai）不上报 token（router 对该引擎返 usage=None），故面板只反映
`requests` 引擎的调用。诚实如此。

search + dispatch 注入 → `python copilot_usage.py` 离线跑 demo()，不碰 Splunk。
"""
from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timezone
from typing import Any, Callable, Optional

logger = logging.getLogger("rst.usage")

# JSON audit 事件落文件被监控进 _internal（无 props.conf）→ `| spath` 抽字段。
# total_tokens=* 只留上报了 token 的事件（agentic 无 usage 的调用自然排除）。
_AUDIT_BASE = "search index=_internal sourcetype=copilot:audit"


def _int(v) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


def _num(v) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def month_start_epoch(now_epoch: float) -> float:
    """当前 UTC 月的月初 epoch（预算窗口 = 月初至今）。"""
    dt = datetime.fromtimestamp(now_epoch, timezone.utc)
    return dt.replace(day=1, hour=0, minute=0, second=0, microsecond=0).timestamp()


def month_key(now_epoch: float) -> str:
    return datetime.fromtimestamp(now_epoch, timezone.utc).strftime("%Y-%m")


def _window(earliest_epoch: float, latest_epoch: float) -> str:
    # Inline epoch seconds — Splunk accepts numeric epoch as a time modifier;
    # an ISO8601 string with a "+00:00" offset does NOT parse inline and silently
    # matches nothing. total_tokens=* keeps only calls that reported usage.
    #
    # NO `| spath`: the JSON audit events auto-extract via KV_MODE=auto, so an
    # explicit spath would extract total_tokens a SECOND time -> a multivalued
    # field -> sum(total_tokens) double-counts. (report_agg only counts events, so
    # its spath is harmless there; here we sum, so it must go.)
    return f'{_AUDIT_BASE} earliest={int(earliest_epoch)} latest={int(latest_epoch)} total_tokens=*'


# --- token 聚合 --------------------------------------------------------------

def _empty_agg() -> dict:
    return {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "calls": 0,
            "by_operation": [], "by_model": [], "timeline": []}


def token_aggregate(search: Callable[[str, int], list], earliest_epoch: float, latest_epoch: float,
                    interval: str = "1d") -> dict:
    """`search(spl, count) -> list[dict]`。求 token 总量 + 按 operation/model/天分解。
    earliest/latest 为 epoch 秒（见 _window：ISO 串内联不解析）。

    audit 取数不可达 → 全零结构（面板永不整体崩，退化为空）。"""
    out = _empty_agg()
    win = _window(earliest_epoch, latest_epoch)

    try:
        rows = search(f"{win} | stats sum(prompt_tokens) as pt, sum(completion_tokens) as ct, "
                      f"sum(total_tokens) as tt, count as calls", 0)
    except Exception:
        return out
    if rows:
        r = rows[0]
        out["prompt_tokens"] = _int(r.get("pt"))
        out["completion_tokens"] = _int(r.get("ct"))
        out["total_tokens"] = _int(r.get("tt"))
        out["calls"] = _int(r.get("calls"))

    try:
        ops = search(f"{win} | stats sum(total_tokens) as tt, count as calls by operation "
                     f"| sort -tt | head 20", 0)
        out["by_operation"] = [{"operation": r.get("operation") or "unknown",
                                "total_tokens": _int(r.get("tt")), "calls": _int(r.get("calls"))}
                               for r in ops]
    except Exception:
        pass

    try:
        # kind splits embeddings off the LLM calls: apply_cost prices them only
        # from an explicit token_prices entry, never default_token_price.
        # served_model = who answered after router failover; older events and
        # embeddings only carry model.
        mods = search(f'{win} | eval model=coalesce(served_model, model) '
                      f'| eval kind=if(operation="embeddings", "embeddings", "llm") '
                      f"| stats sum(total_tokens) as tt, count as calls by model kind "
                      f"| sort -tt | head 20", 0)
        out["by_model"] = [{"model": r.get("model") or "unknown", "kind": r.get("kind") or "llm",
                            "total_tokens": _int(r.get("tt")), "calls": _int(r.get("calls"))}
                           for r in mods]
    except Exception:
        pass

    try:
        tl = search(f"{win} | bin _time span={interval} | stats sum(total_tokens) as tt by _time "
                    f"| sort _time", 0)
        out["timeline"] = [{"ts": r.get("_time"), "total_tokens": _int(r.get("tt"))} for r in tl]
    except Exception:
        pass
    return out


# --- 成本折算（可选，仅配了单价才算）----------------------------------------

def parse_prices(raw: Any) -> dict[str, float]:
    """[usage] token_prices（JSON 串 {model: USD-per-1M-tokens}）→ dict。脏值 → {}。"""
    if isinstance(raw, dict):
        src = raw
    else:
        try:
            src = json.loads(raw) if raw else {}
        except (TypeError, ValueError):
            return {}
    out: dict[str, float] = {}
    if isinstance(src, dict):
        for k, v in src.items():
            p = _num(v)
            if p > 0:
                out[str(k)] = p
    return out


def _cost_of(total_tokens: int, price_per_1m: float) -> float:
    return round(total_tokens / 1_000_000 * price_per_1m, 4)


def apply_cost(agg: dict, prices: dict[str, float], default_price: Optional[float] = None) -> dict:
    """给聚合结果补 cost_usd（就地）。仅当某 model 配了单价（或有 default_price）才算；
    全无单价 → cost_usd=None（面板只显示 token）。返回同一 dict 方便链式。
    embeddings（kind=embeddings）只认 token_prices 里的显式单价：它们通常比 LLM 便宜一两个
    数量级，套 LLM 的 default_price 会虚高成本；未配 → cost_usd=None（未计价），token 仍计入预算。"""
    if not prices and not default_price:
        agg["cost_usd"] = None
        agg["priced"] = False
        return agg
    total_cost = 0.0
    for m in agg.get("by_model", []):
        price = prices.get(m["model"])
        if price is None and m.get("kind") != "embeddings":
            price = default_price
        if price:
            m["cost_usd"] = _cost_of(m["total_tokens"], price)
            total_cost += m["cost_usd"]
        else:
            m["cost_usd"] = None
    agg["cost_usd"] = round(total_cost, 4)
    agg["priced"] = True
    return agg


# --- 预算状态 ----------------------------------------------------------------

def budget_status(total_tokens: int, budget: int) -> dict:
    """月度 token 预算态。budget<=0 → 未设（disabled）。"""
    if budget <= 0:
        return {"budget": 0, "used": total_tokens, "remaining": None, "pct": None, "over": False, "enabled": False}
    pct = round(total_tokens / budget * 100, 1)
    return {"budget": budget, "used": total_tokens, "remaining": max(0, budget - total_tokens),
            "pct": pct, "over": total_tokens >= budget, "enabled": True}


# --- conf 读取 ---------------------------------------------------------------

def _usage_stanza(conf: Optional[dict] = None) -> dict:
    """copilot.conf [usage] 合并读（无 session key，cli_common）。注入 conf 供离线测。"""
    if conf is not None:
        return conf
    try:
        from splunk.clilib import cli_common
        return cli_common.getConfStanza("copilot", "usage") or {}
    except Exception:
        return {}


def overview(session_key: str, *, now_epoch: Optional[float] = None, search=None,
             conf: Optional[dict] = None) -> dict:
    """面板数据：月初至今 token 聚合 + 可选成本 + 预算态。search/conf 可注入离线测。"""
    now = time.time() if now_epoch is None else now_epoch
    start = month_start_epoch(now)
    if search is None:
        from copilot_schema import oneshot
        search = lambda spl, count=0: oneshot(session_key, spl, count=count)  # noqa: E731

    agg = token_aggregate(search, start, now, interval="1d")
    st = _usage_stanza(conf)
    prices = parse_prices(st.get("token_prices"))
    default_price = _num(st.get("default_token_price")) or None
    apply_cost(agg, prices, default_price)
    budget = _int(st.get("monthly_token_budget"))
    return {
        "month": month_key(now),
        "period_start": _iso(start),
        "period_end": _iso(now),
        "tokens": agg,
        "budget": budget_status(agg["total_tokens"], budget),
        "currency": str(st.get("currency") or "USD"),
    }


# --- 预算告警（copilot_tick 驱动）-------------------------------------------

def tick_budget(kv, session_key, *, now_epoch: Optional[float] = None, search=None,
                conf: Optional[dict] = None, dispatch=None) -> list:
    """TICK_JOB 入口：月初至今 token 越预算 → 经现有 notify 渠道派一次告警。

    未设预算 → []（feature off）。越界时用 dispatch_alert 路由到按阈值匹配的 notify targets；
    ref=usage-budget-{YYYY-MM} → enqueue 幂等保证每月每 target 只一条（不重复轰炸）。
    返回 [enqueued_count]（0 = 未越界 / 无匹配 target / 已发过）。"""
    st = _usage_stanza(conf)
    budget = _int(st.get("monthly_token_budget"))
    if budget <= 0:
        return []
    now = time.time() if now_epoch is None else now_epoch
    start = month_start_epoch(now)
    if search is None:
        from copilot_schema import oneshot
        search = lambda spl, count=0: oneshot(session_key, spl, count=count)  # noqa: E731

    agg = token_aggregate(search, start, now, interval="1d")
    total = agg["total_tokens"]
    if total < budget:
        return []

    mk = month_key(now)
    pct = round(total / budget * 100, 1)
    alert = {
        "severity": str(st.get("alert_severity") or "high"),
        "attack_intent": f"LLM token 用量超月度预算（{mk}）",
        "entity": f"{total:,} / {budget:,} tokens（{pct}%）",
        "entity_field": "usage",
        "recommendation": "复核 copilot.conf [usage] monthly_token_budget 或排查异常调用量。",
        "is_likely_fp": False,
    }
    if dispatch is None:
        from copilot_notify import dispatch_alert
        dispatch = dispatch_alert
    try:
        n = dispatch(kv, session_key, alert, ref=f"usage-budget-{mk}")
    except Exception as e:  # noqa: BLE001 — 告警失败不该炸 tick
        logger.warning("usage_budget_alert_failed", extra={"error": str(e)})
        return []
    if n:
        logger.info("usage_budget_alert_sent", extra={"month": mk, "used": total, "budget": budget, "targets": n})
    return [n]


# --- 离线自检 ----------------------------------------------------------------
def demo() -> None:
    # month 边界
    ms = month_start_epoch(datetime(2026, 7, 13, 5, 0, tzinfo=timezone.utc).timestamp())
    assert _iso(ms).startswith("2026-07-01T00:00:00")
    assert month_key(ms) == "2026-07"

    # token_aggregate：注入 fake search 按 SPL 形状返行
    def fake_search(spl, count=0):
        if "count as calls by operation" in spl:
            return [{"operation": "nl2spl", "tt": "1200", "calls": "3"},
                    {"operation": "investigate", "tt": "800", "calls": "1"}]
        if "count as calls by model" in spl:
            return [{"model": "gpt-4o", "tt": "1500", "calls": "2"},
                    {"model": "ark-code-latest", "tt": "500", "calls": "2"},
                    {"model": "text-embedding-3-small", "kind": "embeddings", "tt": "300", "calls": "5"}]
        if "by _time" in spl:
            return [{"_time": "2026-07-12", "tt": "1000"}, {"_time": "2026-07-13", "tt": "1000"}]
        # 总计行
        return [{"pt": "1400", "ct": "600", "tt": "2000", "calls": "4"}]
    e0, l0 = 1719792000.0, 1720846800.0   # epoch 秒（窗口串内联用；fake_search 不看窗口）
    # _window 内联 epoch（非 ISO 串）
    assert "earliest=1719792000 latest=1720846800" in _window(e0, l0)
    agg = token_aggregate(fake_search, e0, l0)
    assert agg["total_tokens"] == 2000 and agg["prompt_tokens"] == 1400 and agg["calls"] == 4, agg
    assert agg["by_operation"][0]["operation"] == "nl2spl" and agg["by_operation"][0]["total_tokens"] == 1200
    assert len(agg["timeline"]) == 2 and agg["by_model"][0]["model"] == "gpt-4o"
    seen = []
    token_aggregate(lambda spl, count=0: seen.append(spl) or [], e0, l0)
    assert any("eval model=coalesce(served_model, model) |" in s and "by model kind" in s for s in seen), seen

    # 取数不可达 → 全零
    def boom(spl, count=0):
        raise RuntimeError("no splunk")
    assert token_aggregate(boom, e0, l0) == _empty_agg()

    # 成本：仅配了单价才算
    prices = parse_prices('{"gpt-4o": 2.5, "ark-code-latest": 0.0}')  # 0 单价剔除
    assert prices == {"gpt-4o": 2.5}
    assert parse_prices("not-json") == {} and parse_prices("") == {}
    a2 = apply_cost(dict(agg, by_model=[dict(m) for m in agg["by_model"]]), prices, default_price=1.0)
    assert a2["priced"] is True
    gpt = [m for m in a2["by_model"] if m["model"] == "gpt-4o"][0]
    assert gpt["cost_usd"] == _cost_of(1500, 2.5) == round(1500 / 1e6 * 2.5, 4)
    ark = [m for m in a2["by_model"] if m["model"] == "ark-code-latest"][0]
    assert ark["cost_usd"] == _cost_of(500, 1.0)          # 回退 default_price
    embr = [m for m in a2["by_model"] if m["kind"] == "embeddings"][0]
    assert embr["cost_usd"] is None                       # embeddings 不套 LLM default_price
    assert a2["cost_usd"] == round(gpt["cost_usd"] + ark["cost_usd"], 4)
    # 全无单价 → cost None
    a3 = apply_cost(dict(agg, by_model=[dict(m) for m in agg["by_model"]]), {}, None)
    assert a3["cost_usd"] is None and a3["priced"] is False

    # 预算态
    assert budget_status(2000, 0)["enabled"] is False
    b = budget_status(2000, 5000)
    assert b["over"] is False and b["remaining"] == 3000 and b["pct"] == 40.0
    assert budget_status(6000, 5000)["over"] is True

    # overview（注入 search + conf）
    ov = overview("SK", now_epoch=datetime(2026, 7, 13, 5, 0, tzinfo=timezone.utc).timestamp(),
                  search=fake_search, conf={"monthly_token_budget": "5000", "token_prices": '{"gpt-4o": 2.5}'})
    assert ov["month"] == "2026-07" and ov["tokens"]["total_tokens"] == 2000
    assert ov["budget"]["budget"] == 5000 and ov["budget"]["over"] is False
    assert ov["tokens"]["priced"] is True

    # tick_budget：未设预算 → []
    assert tick_budget(None, "SK", conf={}, search=fake_search) == []
    # 未越界 → []
    assert tick_budget(None, "SK", conf={"monthly_token_budget": "5000"},
                       now_epoch=ms, search=fake_search) == []
    # 越界 → dispatch 一次（注入 dispatch 捕获）
    calls = []

    def fake_dispatch(kv, sk, alert, ref):
        calls.append((alert, ref))
        return 2
    fired = tick_budget(None, "SK", conf={"monthly_token_budget": "1000", "alert_severity": "critical"},
                        now_epoch=datetime(2026, 7, 13, 5, 0, tzinfo=timezone.utc).timestamp(),
                        search=fake_search, dispatch=fake_dispatch)
    assert fired == [2], fired
    assert calls[0][1] == "usage-budget-2026-07" and calls[0][0]["severity"] == "critical"
    assert "2,000 / 1,000" in calls[0][0]["entity"]
    # dispatch 抛错 → 吞掉返 []
    def boom_dispatch(kv, sk, alert, ref):
        raise RuntimeError("notify down")
    assert tick_budget(None, "SK", conf={"monthly_token_budget": "1000"},
                       now_epoch=ms, search=fake_search, dispatch=boom_dispatch) == []

    print("copilot_usage self-check OK")


if __name__ == "__main__":
    demo()
