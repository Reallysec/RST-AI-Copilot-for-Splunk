# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Platform check-up: is this Splunk itself healthy, and is data still landing?
the Elastic edition ``platform_ops/{probe,checks}.py`` equivalent, over splunkd's own REST
endpoints and two ``_internal`` searches instead of the ES admin APIs.

Deterministic rules, no LLM — the page runs it on every visit. Each check
degrades to ``unknown`` instead of raising: a Free-licence box 404s the
licenser/cluster endpoints, a non-admin user is refused ``server/health`` —
neither must blank out the other checks. The LLM reading of the report is
``copilot_platform_handler`` op=interpret.

``run_all(rest, search)`` takes two callables so the module stays splunk-free
for ``demo()``: ``rest(path) -> dict`` (splunkd JSON, raises on HTTP error) and
``search(spl) -> list[dict]`` (oneshot rows).

Check ids (``PlatformCheck.id`` in ``lib/api/platform.ts``):
  splunkd_health      server/health/splunkd/details — the health tree splunkd shows top-right
  indexer_cluster     cluster/manager/info — n/a on a single instance (that is OK, not unknown)
  license_usage       licenser/pools + licenser/localpeer — quota % and violation warnings
  internal_errors     index=_internal log_level=ERROR, 24h, by component
  scheduler_skipped   sourcetype=scheduler status=skipped ratio, 24h
  kvstore             kvstore/status current.status
  ingest_freshness    | metadata type=sourcetypes — newest event age per sourcetype
  time_baseline       same rows — events from the future = clock/timezone fault
"""

from __future__ import annotations

import time
from datetime import datetime, timezone

OK, WARN, FAIL, UNKNOWN = "ok", "warn", "fail", "unknown"
_SEVERITY = {OK: 0, UNKNOWN: 1, WARN: 2, FAIL: 3}

# 默认阈值；copilot.conf [platform] 同名键可覆盖（handler 读了传进来）。
DEFAULTS = {
    "license_warn_pct": 80,
    "license_fail_pct": 100,
    "errors_warn_24h": 200,
    "errors_fail_24h": 2000,
    "skipped_warn_pct": 5,
    "skipped_fail_pct": 20,
    "stale_warn_h": 6,
    "stale_fail_h": 24,
    "ahead_warn_min": 5,
    "ahead_fail_min": 30,
    # 冷门 sourcetype 本来就几天一条；总量低于这个数不参与新鲜度判定。
    "freshness_min_events": 100,
}

TITLES = {
    "splunkd_health": "splunkd 健康状态",
    "indexer_cluster": "索引器集群",
    "license_usage": "许可用量",
    "internal_errors": "内部错误率",
    "scheduler_skipped": "调度队列",
    "kvstore": "KV store",
    "ingest_freshness": "数据接入新鲜度",
    "time_baseline": "时间基线",
}


def thresholds(conf: dict | None) -> dict:
    out = dict(DEFAULTS)
    for k in DEFAULTS:
        v = (conf or {}).get(k)
        try:
            if v not in (None, ""):
                out[k] = type(DEFAULTS[k])(float(v))
        except (TypeError, ValueError):
            pass
    return out


def _result(id_, verdict, summary, detail=None, advice=""):
    return {"id": id_, "title": TITLES[id_], "verdict": verdict, "summary": summary,
            "detail": detail or {}, "advice": advice}


def _unknown(id_, reason):
    return _result(id_, UNKNOWN, f"无法检查：{reason}")


def friendly_error(e: Exception) -> str:
    """splunkd HTTP failures → one Chinese line the operator can act on."""
    s = str(e)
    low = s.lower()
    if "403" in low or "forbidden" in low or "insufficient" in low:
        return "权限不足：当前账号缺少读取该端点的 capability"
    if "404" in low or "not found" in low or "does not exist" in low:
        return "端点不存在（该功能未启用或此版本 / 许可不提供）"
    if "401" in low or "unauthor" in low:
        return "会话无效，请重新登录"
    if "timed out" in low or "timeout" in low:
        return "请求超时，splunkd 可能负载较高"
    return f"探测失败：{s[:200]}"


def _entries(data: dict) -> list[dict]:
    return [e.get("content") or {} for e in (data or {}).get("entry") or []]


def _num(v, default=0.0) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------------- checks ----

def check_splunkd_health(rest) -> dict:
    cid = "splunkd_health"
    try:
        data = rest("/services/server/health/splunkd/details")
    except Exception as e:  # noqa: BLE001
        return _unknown(cid, friendly_error(e))
    root = (_entries(data) or [{}])[0]
    color = str(root.get("health") or "").lower()
    # features 是嵌套 dict：{feature: {health, features: {...}, reasons: {...}}}
    bad = []

    def walk(node: dict, path: str):
        for name, sub in (node.get("features") or {}).items():
            if not isinstance(sub, dict):
                continue
            h = str(sub.get("health") or "").lower()
            p = f"{path}/{name}" if path else name
            if h in ("red", "yellow"):
                reasons = sub.get("reasons") or {}
                why = ""
                if isinstance(reasons, dict):
                    for r in reasons.values():
                        if isinstance(r, dict):
                            why = "; ".join(str(x.get("reason") or "") for x in r.values() if isinstance(x, dict)) or why
                bad.append({"feature": p, "health": h, "reason": why[:200]})
            walk(sub, p)

    walk(root, "")
    detail = {"health": color, "features": bad}
    if color == "red":
        return _result(cid, FAIL, "splunkd 健康树为 red：有子系统已不可用（索引、搜索或转发可能受影响）。", detail,
                       "打开 设置 → 健康报告管理器，按红色的 feature 逐项看 reason；常见是磁盘满、索引队列阻塞、KV store 停止。")
    if color == "yellow":
        return _result(cid, WARN, f"splunkd 健康树为 yellow：{len(bad)} 个子项需留意。", detail,
                       "查看健康报告里黄色项的 reason；多数是队列偶发拥塞或搜索并发接近上限。")
    if color == "green":
        return _result(cid, OK, "splunkd 健康树为 green。", detail)
    return _unknown(cid, "响应里没有 health 字段")


def check_indexer_cluster(rest) -> dict:
    cid = "indexer_cluster"
    try:
        data = rest("/services/cluster/manager/info")
    except Exception as e:  # noqa: BLE001
        low = str(e).lower()
        if "404" in low or "not enabled" in low or "not a cluster" in low or "not found" in low:
            return _result(cid, OK, "未启用索引器集群（单实例部署），无需检查副本与搜索因子。", {"mode": "standalone"})
        return _unknown(cid, friendly_error(e))
    info = (_entries(data) or [{}])[0]
    searchable = str(info.get("all_data_is_searchable", "")).lower() in ("1", "true")
    rf = str(info.get("replication_factor_met", "")).lower() in ("1", "true")
    sf = str(info.get("search_factor_met", "")).lower() in ("1", "true")
    maint = str(info.get("maintenance_mode", "")).lower() in ("1", "true")
    detail = {"all_data_is_searchable": searchable, "replication_factor_met": rf,
              "search_factor_met": sf, "maintenance_mode": maint, "label": info.get("label")}
    if not searchable:
        return _result(cid, FAIL, "集群有数据不可搜索：存在没有可用副本的 bucket。", detail,
                       "在集群管理器的 Indexer Clustering 页看哪些 peer 掉线；先把 peer 拉回来，再看 bucket 修复进度。不要在此时重启管理器。")
    if not (rf and sf):
        return _result(cid, WARN, "副本因子或搜索因子未满足：集群正在修复，或有 peer 长期不在线。", detail,
                       "等修复完成；若长时间不满足，检查 peer 数量是否够（peer 数 ≥ 副本因子）。")
    if maint:
        return _result(cid, WARN, "集群处于维护模式：bucket 修复已暂停。", detail, "维护结束后记得退出维护模式（`splunk disable maintenance-mode`）。")
    return _result(cid, OK, "索引器集群副本 / 搜索因子均满足，数据全部可搜索。", detail)


def check_license_usage(rest, th: dict) -> dict:
    cid = "license_usage"
    try:
        pools = _entries(rest("/services/licenser/pools"))
    except Exception as e:  # noqa: BLE001
        return _unknown(cid, friendly_error(e))
    warnings = None
    try:
        peer = (_entries(rest("/services/licenser/localpeer")) or [{}])[0]
        warnings = int(_num(peer.get("warning_count"), 0))
    except Exception:  # noqa: BLE001 — Free 许可没有这个端点
        pass
    rows, worst_pct = [], 0.0
    for p in pools:
        quota = p.get("effective_quota") or p.get("quota")
        used = _num(p.get("used_bytes"))
        q = _num(quota, 0)
        pct = round(used / q * 100, 1) if q > 0 else None
        rows.append({"pool": p.get("stack_id") or p.get("description") or "-", "used_gb": round(used / 1e9, 2),
                     "quota_gb": round(q / 1e9, 2) if q > 0 else None, "used_pct": pct})
        if pct is not None:
            worst_pct = max(worst_pct, pct)
    detail = {"pools": rows, "warning_count": warnings}
    if warnings is not None and warnings >= 5:
        return _result(cid, FAIL, f"30 天内已有 {warnings} 次许可超量警告：达到违规阈值，搜索将被禁用。", detail,
                       "立即减少接入量或申请更大许可；违规期间只有 _internal 可搜。")
    if worst_pct >= th["license_fail_pct"]:
        return _result(cid, FAIL, f"今日许可用量已达 {worst_pct:.0f}%，超出配额会记一次警告。", detail,
                       "查 `index=_internal source=*license_usage.log* type=Usage | stats sum(b) by idx` 找占量最大的索引，看有没有异常来源。")
    if worst_pct >= th["license_warn_pct"] or (warnings or 0) >= 3:
        return _result(cid, WARN, f"许可用量 {worst_pct:.0f}%"
                       + (f"，30 天内 {warnings} 次警告" if warnings else "") + "，接近上限。", detail,
                       "关注用量最大的 index / sourcetype 的日增趋势；连续 5 次警告会触发违规。")
    if not rows:
        return _result(cid, OK, "许可池为空（Free 许可或未配置配额）。", detail)
    return _result(cid, OK, f"许可用量 {worst_pct:.0f}%，正常。", detail)


def check_internal_errors(search, th: dict) -> dict:
    cid = "internal_errors"
    try:
        rows = search('search index=_internal log_level=ERROR earliest=-24h '
                      '| stats count by component | sort -count | head 10')
    except Exception as e:  # noqa: BLE001
        return _unknown(cid, friendly_error(e))
    comps = [{"component": r.get("component"), "count": int(_num(r.get("count")))} for r in rows]
    total = sum(c["count"] for c in comps)
    detail = {"errors_24h": total, "by_component": comps}
    top = comps[0]["component"] if comps else ""
    if total >= th["errors_fail_24h"]:
        return _result(cid, FAIL, f"近 24h 有 {total} 条 ERROR（最多来自 {top}）：某个子系统在持续报错。", detail,
                       f'`index=_internal log_level=ERROR component={top} | head 50` 看具体报错；接入类错误常见于 forwarder 断连或 props 解析失败。')
    if total >= th["errors_warn_24h"]:
        return _result(cid, WARN, f"近 24h 有 {total} 条 ERROR（最多来自 {top}）。", detail,
                       f'`index=_internal log_level=ERROR component={top}` 看是不是同一条在重复。')
    return _result(cid, OK, f"近 24h ERROR {total} 条，在正常范围。", detail)


def check_scheduler_skipped(search, th: dict) -> dict:
    cid = "scheduler_skipped"
    try:
        rows = search('search index=_internal sourcetype=scheduler earliest=-24h '
                      '| stats count as total count(eval(status="skipped")) as skipped '
                      'count(eval(status="success")) as success')
        top = search('search index=_internal sourcetype=scheduler status=skipped earliest=-24h '
                     '| stats count by savedsearch_name, reason | sort -count | head 5')
    except Exception as e:  # noqa: BLE001
        return _unknown(cid, friendly_error(e))
    r = rows[0] if rows else {}
    total, skipped = int(_num(r.get("total"))), int(_num(r.get("skipped")))
    pct = round(skipped / total * 100, 1) if total else 0.0
    detail = {"runs_24h": total, "skipped_24h": skipped, "skipped_pct": pct,
              "top_skipped": [{"savedsearch": t.get("savedsearch_name"), "reason": t.get("reason"),
                               "count": int(_num(t.get("count")))} for t in top]}
    if total == 0:
        return _result(cid, OK, "近 24h 没有计划搜索运行记录（没有启用的定时搜索）。", detail)
    if pct >= th["skipped_fail_pct"]:
        return _result(cid, FAIL, f"近 24h 有 {pct:.0f}% 的计划搜索被跳过：检测规则和告警可能没有跑。", detail,
                       "跳过原因多为并发上限（max_searches_perc）或上一轮还没跑完。错峰 cron、缩短搜索窗口，或提高 limits.conf 的调度并发。")
    if pct >= th["skipped_warn_pct"]:
        return _result(cid, WARN, f"近 24h 有 {pct:.0f}% 的计划搜索被跳过。", detail,
                       "看 top_skipped 里哪几条最常跳；把它们的 cron 错开整点。")
    return _result(cid, OK, f"近 24h 计划搜索 {total} 次，跳过 {skipped} 次。", detail)


def check_kvstore(rest) -> dict:
    cid = "kvstore"
    try:
        data = rest("/services/kvstore/status")
    except Exception as e:  # noqa: BLE001
        return _unknown(cid, friendly_error(e))
    cur = ((_entries(data) or [{}])[0].get("current")) or {}
    status = str(cur.get("status") or "").lower()
    detail = {"status": status, "storageEngine": cur.get("storageEngine"), "replicationStatus": cur.get("replicationStatus")}
    if status == "ready":
        return _result(cid, OK, "KV store 就绪。", detail)
    if status in ("disabled",):
        return _result(cid, FAIL, "KV store 已禁用：本 App 的会话、知识库、分析记录都存在 KV store 里，全部不可用。", detail,
                       "server.conf [kvstore] disabled=false 后重启 splunkd。")
    if status in ("starting", "initializing"):
        return _result(cid, WARN, f"KV store 状态 {status}：正在启动。", detail, "稍后再查；持续不就绪看 mongod.log。")
    return _result(cid, FAIL, f"KV store 状态 {status or '未知'}。", detail,
                   "看 `index=_internal source=*mongod.log*` 与 `component=KVStore*`；磁盘满或证书过期是常见原因。")


_META_SPL = ('| metadata type=sourcetypes index=* | eval age_s=now()-recentTime, ahead_s=recentTime-now() '
             '| fields sourcetype totalCount recentTime age_s ahead_s | sort -age_s')


def _meta_rows(search, th: dict) -> list[dict]:
    rows = []
    for r in search(_META_SPL):
        st = r.get("sourcetype") or ""
        if not st or st.startswith("splunk") or st.startswith("_"):
            continue
        rows.append({"sourcetype": st, "totalCount": int(_num(r.get("totalCount"))),
                     "recentTime": _iso(_num(r.get("recentTime"))),
                     "age_h": round(_num(r.get("age_s")) / 3600, 1),
                     "ahead_min": round(_num(r.get("ahead_s")) / 60, 1)})
    return rows


def check_freshness_and_time(search, th: dict) -> tuple[dict, dict]:
    """One ``| metadata`` call feeds two checks: staleness and clock skew."""
    try:
        rows = _meta_rows(search, th)
    except Exception as e:  # noqa: BLE001
        msg = friendly_error(e)
        return _unknown("ingest_freshness", msg), _unknown("time_baseline", msg)

    # --- freshness ---
    cid = "ingest_freshness"
    eligible = [r for r in rows if r["totalCount"] >= th["freshness_min_events"]]
    if not eligible:
        fresh = _result(cid, UNKNOWN, "没有事件量足够的 sourcetype 可供判定（新装实例或还没接入数据）。", {"sourcetypes": rows[:20]})
    else:
        for r in eligible:
            r["verdict"] = FAIL if r["age_h"] >= th["stale_fail_h"] else WARN if r["age_h"] >= th["stale_warn_h"] else OK
        stale = [r for r in eligible if r["verdict"] != OK]
        worst = max((r["verdict"] for r in eligible), key=lambda v: _SEVERITY[v])
        detail = {"sourcetypes": eligible[:30]}
        if worst == OK:
            fresh = _result(cid, OK, f"{len(eligible)} 个 sourcetype 近期都有新数据写入。", detail)
        else:
            fresh = _result(cid, worst, "以下 sourcetype 最后一条事件已超过阈值，接入可能中断：" + "、".join(
                f"{r['sourcetype']}({r['age_h']}h)" for r in stale[:6]), detail,
                "检查对应 forwarder / HEC / 输入是否在跑：`index=_internal sourcetype=splunkd component=TcpInputProc` "
                "看断连；forwarder 侧看 splunkd.log 的 TcpOutputProc。")

    # --- time baseline（领先 now 才算错；落后交给新鲜度）---
    cid = "time_baseline"
    ahead = [r for r in rows if r["ahead_min"] >= th["ahead_warn_min"]]
    for r in ahead:
        r["verdict"] = FAIL if r["ahead_min"] >= th["ahead_fail_min"] else WARN
    detail = {"now": _iso(time.time()), "ahead": ahead[:20]}
    if not rows:
        tb = _result(cid, UNKNOWN, "没有 sourcetype 可供比对。", detail)
    elif not ahead:
        tb = _result(cid, OK, "索引里的时间与 splunkd 时间一致，未发现「未来」的事件。", detail)
    else:
        worst = max((r["verdict"] for r in ahead), key=lambda v: _SEVERITY[v])
        tb = _result(cid, worst, "以下 sourcetype 写入了「未来」的事件（比当前时间还晚）：" + "、".join(
            f"{r['sourcetype']}(+{r['ahead_min']}分钟)" for r in ahead[:6]), detail,
            "偏移接近整小时（如 +480 分钟）基本是 props.conf 的 TZ 没配，把本地时间当 UTC 索引了；"
            "零星几分钟是数据源主机时钟快，查它的 NTP。已索引的事件时间改不了，只能修采集再等新数据。")
    return fresh, tb


def _iso(epoch) -> str:
    try:
        return datetime.fromtimestamp(float(epoch), tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except (TypeError, ValueError, OSError, OverflowError):
        return ""


def _safe(cid, fn, *a):
    try:
        return fn(*a)
    except Exception as e:  # noqa: BLE001 — one check's bug must not blank the report
        return _unknown(cid, f"内部错误：{e}")


def run_all(rest, search, conf: dict | None = None) -> dict:
    th = thresholds(conf)
    checks = [
        _safe("splunkd_health", check_splunkd_health, rest),
        _safe("indexer_cluster", check_indexer_cluster, rest),
        _safe("license_usage", check_license_usage, rest, th),
        _safe("internal_errors", check_internal_errors, search, th),
        _safe("scheduler_skipped", check_scheduler_skipped, search, th),
        _safe("kvstore", check_kvstore, rest),
    ]
    try:
        checks.extend(check_freshness_and_time(search, th))
    except Exception as e:  # noqa: BLE001
        checks.extend([_unknown("ingest_freshness", f"内部错误：{e}"), _unknown("time_baseline", f"内部错误：{e}")])
    counts = {OK: 0, WARN: 0, FAIL: 0, UNKNOWN: 0}
    overall = OK
    for c in checks:
        counts[c["verdict"]] += 1
        if _SEVERITY[c["verdict"]] > _SEVERITY[overall]:
            overall = c["verdict"]
    return {"generated_at": _iso(time.time()), "verdict": overall, "counts": counts, "checks": checks}


# ---------------------------------------------------------- interpret ------

_VERDICT_ORDER = {FAIL: 0, WARN: 1, UNKNOWN: 2, OK: 3}
_ACTIONS_MAX, _CONCLUSION_MAX, _TITLE_MAX, _WHY_MAX, _HOW_MAX = 5, 300, 80, 300, 500


def problem_checks(report: dict) -> list[dict]:
    return [c for c in report.get("checks", []) if c.get("verdict") != OK]


def retrieval_query(problems: list[dict]) -> str:
    return " ".join(f"{c.get('title', '')} {c.get('summary', '')}" for c in problems)[:500]


def fallback_interpretation(problems: list[dict]) -> dict:
    """Model failed → still useful: the checks' own advice, fail first."""
    ordered = sorted(problems, key=lambda c: _VERDICT_ORDER.get(c.get("verdict"), 9))
    n_fail = sum(1 for c in problems if c.get("verdict") == FAIL)
    n_warn = sum(1 for c in problems if c.get("verdict") == WARN)
    return normalize_interpretation({
        "conclusion": f"发现 {n_fail} 项异常、{n_warn} 项需注意，详见下方各项结论。",
        "actions": [{"title": c.get("title", ""), "why": c.get("summary", ""),
                     "how": c.get("advice") or "请参考上方检查详情自行核实。"} for c in ordered[:_ACTIONS_MAX]],
    })


def _clip(s, n):
    s = "" if s is None else str(s)
    return s if len(s) <= n else s[: n - 1] + "…"


def normalize_interpretation(payload: dict) -> dict:
    out = {"conclusion": _clip((payload or {}).get("conclusion", ""), _CONCLUSION_MAX), "actions": []}
    for item in ((payload or {}).get("actions") or [])[:_ACTIONS_MAX]:
        if isinstance(item, dict) and item.get("title"):
            out["actions"].append({"title": _clip(item["title"], _TITLE_MAX),
                                   "why": _clip(item.get("why") or "", _WHY_MAX),
                                   "how": _clip(item.get("how") or "", _HOW_MAX)})
    return out


# ---------------------------------------------------------------- demo -----

def demo():
    now = time.time()

    def rest_ok(path):
        if path.endswith("splunkd/details"):
            return {"entry": [{"content": {"health": "yellow", "features": {
                "Index Processor": {"health": "yellow", "features": {}, "reasons": {"red": {}, "yellow": {
                    "1": {"reason": "queue 90% full"}}}}}}}]}
        if "cluster/manager" in path:
            raise RuntimeError("HTTP 404 Not Found")
        if path.endswith("licenser/pools"):
            return {"entry": [{"content": {"stack_id": "enterprise", "used_bytes": 9e8, "effective_quota": 1e9}}]}
        if path.endswith("licenser/localpeer"):
            return {"entry": [{"content": {"warning_count": "1"}}]}
        if path.endswith("kvstore/status"):
            return {"entry": [{"content": {"current": {"status": "ready"}}}]}
        raise RuntimeError("HTTP 403 Forbidden")

    def search_ok(spl):
        if "log_level=ERROR" in spl:
            return [{"component": "TcpInputProc", "count": "250"}]
        if "status=skipped" in spl and "savedsearch_name" in spl:
            return [{"savedsearch_name": "Brute force", "reason": "maxconcurrent", "count": "3"}]
        if "sourcetype=scheduler" in spl:
            return [{"total": "100", "skipped": "3", "success": "97"}]
        if "metadata" in spl:
            return [{"sourcetype": "linux_secure", "totalCount": "1200", "recentTime": str(now - 30 * 3600),
                     "age_s": str(30 * 3600), "ahead_s": str(-30 * 3600)},
                    {"sourcetype": "pan:traffic", "totalCount": "600", "recentTime": str(now + 600),
                     "age_s": "-600", "ahead_s": "600"},
                    {"sourcetype": "rare", "totalCount": "3", "recentTime": str(now - 99 * 3600),
                     "age_s": str(99 * 3600), "ahead_s": "0"}]
        return []

    r = run_all(rest_ok, search_ok, {"errors_warn_24h": "100"})
    by = {c["id"]: c for c in r["checks"]}
    assert len(r["checks"]) == 8 and r["verdict"] == FAIL, r["verdict"]
    assert by["splunkd_health"]["verdict"] == WARN and by["splunkd_health"]["detail"]["features"][0]["feature"] == "Index Processor"
    assert by["indexer_cluster"]["verdict"] == OK and by["indexer_cluster"]["detail"]["mode"] == "standalone"
    assert by["license_usage"]["verdict"] == WARN and by["license_usage"]["detail"]["pools"][0]["used_pct"] == 90.0
    assert by["internal_errors"]["verdict"] == WARN  # conf threshold 100 applied
    assert by["scheduler_skipped"]["verdict"] == OK and by["scheduler_skipped"]["detail"]["skipped_pct"] == 3.0
    assert by["kvstore"]["verdict"] == OK
    assert by["ingest_freshness"]["verdict"] == FAIL  # linux_secure 30h stale; "rare" too small to count
    assert [s["sourcetype"] for s in by["ingest_freshness"]["detail"]["sourcetypes"]] == ["linux_secure", "pan:traffic"]
    assert by["time_baseline"]["verdict"] == WARN and by["time_baseline"]["detail"]["ahead"][0]["sourcetype"] == "pan:traffic"
    assert r["counts"] == {OK: 3, WARN: 4, FAIL: 1, UNKNOWN: 0}, r["counts"]

    # every probe failing → all unknown, never raises
    def boom(*_a):
        raise RuntimeError("HTTP 403 Forbidden")
    r2 = run_all(boom, boom)
    assert all(c["verdict"] == UNKNOWN for c in r2["checks"]) and r2["verdict"] == UNKNOWN
    assert "权限不足" in r2["checks"][0]["summary"]

    fb = fallback_interpretation(problem_checks(r))
    assert fb["actions"][0]["title"] == "数据接入新鲜度" and len(fb["actions"]) == 5
    assert normalize_interpretation({"conclusion": "x" * 400, "actions": [{"no": 1}, {"title": "t"}]})["actions"] == [
        {"title": "t", "why": "", "how": ""}]
    print("copilot_platform demo OK")


if __name__ == "__main__":
    demo()
