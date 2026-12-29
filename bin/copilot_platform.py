# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Platform check-up: is this Splunk itself healthy, and is data still landing?
the Elastic edition ``platform_ops/{probe,checks}.py`` equivalent, over splunkd's own REST
endpoints and a few ``_internal`` searches instead of the ES admin APIs.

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
  forwarders          metrics.log tcpin_connections — hosts that sent in the last 24h and went silent
  index_queues        metrics.log group=queue blocked=true ratio, 1h
  disk_space          server/status/partitions-space, this instance and its search peers
  search_concurrency  metrics.log active searches vs. this instance's own limit, 24h
  datamodel_accel     admin/summarization — how much of each accelerated model is built
"""

from __future__ import annotations

import re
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
    "forwarder_silent_min": 60,
    "forwarder_fail_pct": 50,
    "queue_warn_pct": 10,
    "queue_fail_pct": 50,
    "disk_warn_free_pct": 15,
    "disk_fail_free_pct": 5,
    "concurrency_warn_pct": 80,
    "concurrency_fail_pct": 100,
    "accel_warn_pct": 90,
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
    "forwarders": "转发器在线",
    "index_queues": "索引队列",
    "disk_space": "磁盘空间",
    "search_concurrency": "搜索并发",
    "datamodel_accel": "数据模型加速",
}


TITLES_EN = {
    "splunkd_health": "splunkd health",
    "indexer_cluster": "Indexer cluster",
    "license_usage": "License usage",
    "internal_errors": "Internal errors",
    "scheduler_skipped": "Scheduler",
    "kvstore": "KV store",
    "ingest_freshness": "Data freshness",
    "time_baseline": "Clock and time zone",
    "forwarders": "Forwarders",
    "index_queues": "Index queues",
    "disk_space": "Disk space",
    "search_concurrency": "Search concurrency",
    "datamodel_accel": "Data model acceleration",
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


def _result(id_, verdict, summary, detail=None, advice="", *, en):
    """``en`` = (summary, advice) in English; ``run_all`` keeps one language."""
    return {"id": id_, "title": TITLES[id_], "verdict": verdict, "summary": summary,
            "detail": detail or {}, "advice": advice, "en": en}


def _in_language(check: dict, lang: str) -> dict:
    out = {k: v for k, v in check.items() if k != "en"}
    if lang == "en":
        summary, advice = check["en"]
        out.update(title=TITLES_EN[check["id"]], summary=summary, advice=advice or "")
    return out


def _unknown(id_, reason: tuple[str, str]):
    return _result(id_, UNKNOWN, f"无法检查：{reason[0]}", en=(f"Could not check: {reason[1]}", ""))


def friendly_error(e: Exception) -> tuple[str, str]:
    """splunkd HTTP failures → one line the operator can act on, (Chinese, English)."""
    s = str(e)
    low = s.lower()
    if "403" in low or "forbidden" in low or "insufficient" in low:
        return "权限不足：当前账号缺少读取该端点的 capability", "your account lacks the capability to read this endpoint"
    if "404" in low or "not found" in low or "does not exist" in low:
        return "端点不存在（该功能未启用或此版本 / 许可不提供）", "the endpoint does not exist (feature not enabled, or not in this version or license)"
    if "401" in low or "unauthor" in low:
        return "会话无效，请重新登录", "the session is no longer valid, sign in again"
    if "timed out" in low or "timeout" in low:
        return "请求超时，splunkd 可能负载较高", "the request timed out, splunkd may be under heavy load"
    return f"探测失败：{s[:200]}", f"the probe failed: {s[:200]}"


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
                       "打开 设置 → 健康报告管理器，按红色的 feature 逐项看 reason；常见是磁盘满、索引队列阻塞、KV store 停止。",
                       en=("splunkd health is red: a subsystem is down, so indexing, searching or forwarding may be affected.",
                           "Open Settings > Health report manager and read the reason on each red feature. "
                           "Common causes are a full disk, blocked index queues or a stopped KV store."))
    if color == "yellow":
        return _result(cid, WARN, f"splunkd 健康树为 yellow：{len(bad)} 个子项需留意。", detail,
                       "查看健康报告里黄色项的 reason；多数是队列偶发拥塞或搜索并发接近上限。",
                       en=(f"splunkd health is yellow; features to look at: {len(bad)}.",
                           "Read the reason on each yellow feature in the health report. "
                           "Most are brief queue congestion or search concurrency close to the limit."))
    if color == "green":
        return _result(cid, OK, "splunkd 健康树为 green。", detail,
                       en=("splunkd health is green.", ""))
    return _unknown(cid, ("响应里没有 health 字段",
                              "the response has no health field"))


def check_indexer_cluster(rest) -> dict:
    cid = "indexer_cluster"
    try:
        data = rest("/services/cluster/manager/info")
    except Exception as e:  # noqa: BLE001
        low = str(e).lower()
        if "404" in low or "not enabled" in low or "not a cluster" in low or "not found" in low:
            return _result(cid, OK, "未启用索引器集群（单实例部署），无需检查副本与搜索因子。", {"mode": "standalone"},
                       en=("No indexer cluster (single instance), so there are no replication or search factors to check.", ""))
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
                       "在集群管理器的 Indexer Clustering 页看哪些 peer 掉线；先把 peer 拉回来，再看 bucket 修复进度。不要在此时重启管理器。",
                       en=("Some cluster data is not searchable: there are buckets with no usable copy.",
                           "On the cluster manager's Indexer Clustering page, find the peers that are down. Bring them back first, "
                           "then watch bucket fix-up. Do not restart the manager now."))
    if not (rf and sf):
        return _result(cid, WARN, "副本因子或搜索因子未满足：集群正在修复，或有 peer 长期不在线。", detail,
                       "等修复完成；若长时间不满足，检查 peer 数量是否够（peer 数 ≥ 副本因子）。",
                       en=("The replication or search factor is not met: the cluster is repairing itself, or a peer has been away for long.",
                           "Wait for fix-up to finish. If it stays like this, check there are enough peers (at least the replication factor)."))
    if maint:
        return _result(cid, WARN, "集群处于维护模式：bucket 修复已暂停。", detail, "维护结束后记得退出维护模式（`splunk disable maintenance-mode`）。",
                       en=("The cluster is in maintenance mode: bucket fix-up is paused.",
                           "Leave maintenance mode when the work is done (`splunk disable maintenance-mode`)."))
    return _result(cid, OK, "索引器集群副本 / 搜索因子均满足，数据全部可搜索。", detail,
                       en=("Replication and search factors are met and all data is searchable.", ""))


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
                       "立即减少接入量或申请更大许可；违规期间只有 _internal 可搜。",
                       en=(f"{warnings} license warnings in 30 days: this is the violation threshold, and searching will be disabled.",
                           "Cut the data volume or get a larger license now. During a violation only _internal can be searched."))
    if worst_pct >= th["license_fail_pct"]:
        return _result(cid, FAIL, f"今日许可用量已达 {worst_pct:.0f}%，超出配额会记一次警告。", detail,
                       "查 `index=_internal source=*license_usage.log* type=Usage | stats sum(b) by idx` 找占量最大的索引，看有没有异常来源。",
                       en=(f"Today's license usage is {worst_pct:.0f}%. Going over the quota records a warning.",
                           "Run `index=_internal source=*license_usage.log* type=Usage | stats sum(b) by idx` to find the largest "
                           "index, then look for an unusual source."))
    if worst_pct >= th["license_warn_pct"] or (warnings or 0) >= 3:
        return _result(cid, WARN, f"许可用量 {worst_pct:.0f}%"
                       + (f"，30 天内 {warnings} 次警告" if warnings else "") + "，接近上限。", detail,
                       "关注用量最大的 index / sourcetype 的日增趋势；连续 5 次警告会触发违规。",
                       en=(f"License usage is {worst_pct:.0f}%"
                           + (f", with warnings in the last 30 days: {warnings}" if warnings else "") + ". Close to the limit.",
                           "Watch the daily growth of the largest index and sourcetype. Five warnings in 30 days cause a violation."))
    if not rows:
        return _result(cid, OK, "许可池为空（Free 许可或未配置配额）。", detail,
                       en=("No license pool (Free license, or no quota set).", ""))
    return _result(cid, OK, f"许可用量 {worst_pct:.0f}%，正常。", detail,
                       en=(f"License usage is {worst_pct:.0f}%, which is normal.", ""))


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
                       f'`index=_internal log_level=ERROR component={top} | head 50` 看具体报错；接入类错误常见于 forwarder 断连或 props 解析失败。',
                       en=(f"{total} ERROR events in the last 24 h, most from {top}: a subsystem keeps failing.",
                           f"Run `index=_internal log_level=ERROR component={top} | head 50` to read the errors. "
                           "Ingestion errors are often a dropped forwarder connection or a props parsing failure."))
    if total >= th["errors_warn_24h"]:
        return _result(cid, WARN, f"近 24h 有 {total} 条 ERROR（最多来自 {top}）。", detail,
                       f'`index=_internal log_level=ERROR component={top}` 看是不是同一条在重复。',
                       en=(f"{total} ERROR events in the last 24 h, most from {top}.",
                           f"Run `index=_internal log_level=ERROR component={top}` to see whether one message keeps repeating."))
    return _result(cid, OK, f"近 24h ERROR {total} 条，在正常范围。", detail,
                       en=(f"ERROR events in the last 24 h: {total}, within the normal range.", ""))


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
        return _result(cid, OK, "近 24h 没有计划搜索运行记录（没有启用的定时搜索）。", detail,
                       en=("No scheduled searches ran in the last 24 h (none are enabled).", ""))
    if pct >= th["skipped_fail_pct"]:
        return _result(cid, FAIL, f"近 24h 有 {pct:.0f}% 的计划搜索被跳过：检测规则和告警可能没有跑。", detail,
                       "跳过原因多为并发上限（max_searches_perc）或上一轮还没跑完。错峰 cron、缩短搜索窗口，或提高 limits.conf 的调度并发。",
                       en=(f"{pct:.0f}% of scheduled searches were skipped in the last 24 h: detections and alerts may not have run.",
                           "Usual reasons are the concurrency limit (max_searches_perc) or a previous run that had not finished. "
                           "Spread out cron times, shorten search windows, or raise scheduler concurrency in limits.conf."))
    if pct >= th["skipped_warn_pct"]:
        return _result(cid, WARN, f"近 24h 有 {pct:.0f}% 的计划搜索被跳过。", detail,
                       "看 top_skipped 里哪几条最常跳；把它们的 cron 错开整点。",
                       en=(f"{pct:.0f}% of scheduled searches were skipped in the last 24 h.",
                           "See which searches in top_skipped are skipped most, and move their cron off the hour."))
    return _result(cid, OK, f"近 24h 计划搜索 {total} 次，跳过 {skipped} 次。", detail,
                       en=(f"Scheduled searches in the last 24 h: {total}, skipped: {skipped}.", ""))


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
        return _result(cid, OK, "KV store 就绪。", detail,
                       en=("The KV store is ready.", ""))
    if status in ("disabled",):
        return _result(cid, FAIL, "KV store 已禁用：本 App 的会话、知识库、分析记录都存在 KV store 里，全部不可用。", detail,
                       "server.conf [kvstore] disabled=false 后重启 splunkd。",
                       en=("The KV store is disabled: this app keeps its chats, knowledge base and analyses there, so none are available.",
                           "Set disabled=false under [kvstore] in server.conf, then restart splunkd."))
    if status in ("starting", "initializing"):
        return _result(cid, WARN, f"KV store 状态 {status}：正在启动。", detail, "稍后再查；持续不就绪看 mongod.log。",
                       en=(f"The KV store is {status}: it is starting up.", "Check again shortly. If it never gets ready, read mongod.log."))
    return _result(cid, FAIL, f"KV store 状态 {status or '未知'}。", detail,
                   "看 `index=_internal source=*mongod.log*` 与 `component=KVStore*`；磁盘满或证书过期是常见原因。",
                       en=(f"KV store status: {status or 'unknown'}.",
                       "Look at `index=_internal source=*mongod.log*` and `component=KVStore*`. "
                       "A full disk or an expired certificate is a common cause."))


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
        fresh = _result(cid, UNKNOWN, "没有事件量足够的 sourcetype 可供判定（新装实例或还没接入数据）。", {"sourcetypes": rows[:20]},
                       en=("No sourcetype has enough events to judge (new instance, or no data yet).", ""))
    else:
        for r in eligible:
            r["verdict"] = FAIL if r["age_h"] >= th["stale_fail_h"] else WARN if r["age_h"] >= th["stale_warn_h"] else OK
        stale = [r for r in eligible if r["verdict"] != OK]
        worst = max((r["verdict"] for r in eligible), key=lambda v: _SEVERITY[v])
        detail = {"sourcetypes": eligible[:30]}
        if worst == OK:
            fresh = _result(cid, OK, f"{len(eligible)} 个 sourcetype 近期都有新数据写入。", detail,
                       en=(f"All {len(eligible)} sourcetypes have recent data.", ""))
        else:
            fresh = _result(cid, worst, "以下 sourcetype 最后一条事件已超过阈值，接入可能中断：" + "、".join(
                f"{r['sourcetype']}({r['age_h']}h)" for r in stale[:6]), detail,
                "检查对应 forwarder / HEC / 输入是否在跑：`index=_internal sourcetype=splunkd component=TcpInputProc` "
                "看断连；forwarder 侧看 splunkd.log 的 TcpOutputProc。",
                       en=("These sourcetypes have had no new events for too long, so ingestion may have stopped: " + ", ".join(
                    f"{r['sourcetype']} ({r['age_h']} h)" for r in stale[:6]),
                    "Check that the forwarder, HEC or input is running. `index=_internal sourcetype=splunkd "
                    "component=TcpInputProc` shows dropped connections; on the forwarder, look for TcpOutputProc in splunkd.log."))

    # --- time baseline（领先 now 才算错；落后交给新鲜度）---
    cid = "time_baseline"
    ahead = [r for r in rows if r["ahead_min"] >= th["ahead_warn_min"]]
    for r in ahead:
        r["verdict"] = FAIL if r["ahead_min"] >= th["ahead_fail_min"] else WARN
    detail = {"now": _iso(time.time()), "ahead": ahead[:20]}
    if not rows:
        tb = _result(cid, UNKNOWN, "没有 sourcetype 可供比对。", detail,
                       en=("No sourcetype to compare.", ""))
    elif not ahead:
        tb = _result(cid, OK, "索引里的时间与 splunkd 时间一致，未发现「未来」的事件。", detail,
                       en=("Event times agree with splunkd's clock: no events from the future.", ""))
    else:
        worst = max((r["verdict"] for r in ahead), key=lambda v: _SEVERITY[v])
        tb = _result(cid, worst, "以下 sourcetype 写入了「未来」的事件（比当前时间还晚）：" + "、".join(
            f"{r['sourcetype']}(+{r['ahead_min']}分钟)" for r in ahead[:6]), detail,
            "偏移接近整小时（如 +480 分钟）基本是 props.conf 的 TZ 没配，把本地时间当 UTC 索引了；"
            "零星几分钟是数据源主机时钟快，查它的 NTP。已索引的事件时间改不了，只能修采集再等新数据。",
                       en=("These sourcetypes have events dated later than now: " + ", ".join(
                f"{r['sourcetype']} (+{r['ahead_min']} min)" for r in ahead[:6]),
                "An offset near a whole hour (such as +480 min) almost always means TZ is missing in props.conf and local "
                "time was indexed as UTC. A few minutes means the source host's clock is fast: check its NTP. "
                "Indexed events cannot be corrected; fix the input and wait for new data."))
    return fresh, tb


def check_forwarders(search, th: dict) -> dict:
    """Host names stay in detail (masked by field for the LLM), never in the summary."""
    cid = "forwarders"
    silent_s = th["forwarder_silent_min"] * 60
    try:
        rows = search("search index=_internal source=*metrics.log* group=tcpin_connections earliest=-24h "
                      "| eval guid=coalesce(guid, hostname) | stats latest(_time) as last latest(hostname) as host "
                      "latest(fwdType) as type latest(version) as version by guid "
                      f"| eval silent_min=round((now()-last)/60), is_silent=if(now()-last>{silent_s}, 1, 0) "
                      "| eventstats count as total sum(is_silent) as silent | sort -silent_min | head 20")
    except Exception as e:  # noqa: BLE001
        return _unknown(cid, friendly_error(e))
    if not rows:
        return _result(cid, OK, "近 24h 没有转发器连接到本环境（未使用转发器，或 _internal 里没有接收端日志）。",
                       en=("No forwarder connected in the last 24 h (none in use, or no receiver logs in _internal).", ""))
    total, silent = int(_num(rows[0].get("total"))), int(_num(rows[0].get("silent")))
    detail = {"forwarders_24h": total, "silent": silent, "silent_forwarders": [
        {"host": x.get("host"), "type": x.get("type"), "version": x.get("version"),
         "last_seen": _iso(x.get("last")), "silent_min": int(_num(x.get("silent_min")))}
        for x in rows if int(_num(x.get("is_silent")))]}
    if not silent:
        return _result(cid, OK, f"近 24h 出现过的 {total} 个转发器都在发送数据。", detail,
                       en=(f"Forwarders seen in the last 24 h: {total}, all sending data.", ""))
    verdict = FAIL if silent / max(1, total) * 100 >= th["forwarder_fail_pct"] else WARN
    return _result(cid, verdict, f"近 24h 出现过的 {total} 个转发器里，有 {silent} 个已超过 "
                   f"{th['forwarder_silent_min']} 分钟没有发送数据。", detail,
                   "先确认这些主机是否开机、splunkd 服务是否在跑，再到转发器上看 splunkd.log 的 TcpOutputProc。"
                   "大批同时失联多半是接收端、网络或证书的问题，不是单台主机。计划内下线的可以忽略，24 小时后不再计入。",
                       en=(f"{silent} of {total} forwarders seen in the last 24 h have sent nothing for over "
                       f"{th['forwarder_silent_min']} minutes.",
                       "Check that these hosts are up and splunkd is running, then look for TcpOutputProc in splunkd.log on the "
                       "forwarder. Many going silent at once points to the receiver, the network or certificates, not one host. "
                       "Ignore planned shutdowns: they drop off this list after 24 hours."))


# Data flows through them in this order; a full queue also fills the ones before it.
_PIPELINE = ("parsingqueue", "aggqueue", "typingqueue", "indexqueue")


def check_index_queues(search, th: dict) -> dict:
    cid = "index_queues"
    try:
        rows = search("search index=_internal source=*metrics.log* group=queue earliest=-60m "
                      '| stats count as samples count(eval(blocked="true")) as blocked by host name '
                      "| where samples>=10 | eval blocked_pct=round(blocked/samples*100, 1) "
                      f"| eventstats count(eval(blocked_pct>={th['queue_warn_pct']})) as hits "
                      # the worst host of every queue first, so no queue is cut off by a busy one
                      "| sort 0 -blocked_pct | streamstats count as nth by name | sort 0 nth -blocked_pct | head 50")
    except Exception as e:  # noqa: BLE001
        return _unknown(cid, friendly_error(e))
    if not rows:
        return _unknown(cid, ("近 1 小时没有队列指标（metrics.log 未写入，或无权搜索 _internal）",
                              "no queue metrics in the last hour (metrics.log is not being written, or you cannot search _internal)"))
    qs = [{"host": x.get("host"), "queue": x.get("name"), "blocked_pct": _num(x.get("blocked_pct")),
           "samples": int(_num(x.get("samples")))} for x in rows]
    qs.sort(key=lambda q: -q["blocked_pct"])
    hit = [q for q in qs if q["blocked_pct"] >= th["queue_warn_pct"]]
    if not hit:
        return _result(cid, OK, "近 1 小时索引队列没有明显阻塞。", {"queues": qs[:5]},
                       en=("No significant index queue blocking in the last hour.", ""))
    worst = max(q["blocked_pct"] for q in hit)
    n = int(_num(rows[0].get("hits"), len(hit)))
    names = {str(q["queue"]).lower() for q in hit}
    last = next((q for q in reversed(_PIPELINE) if q in names), None)
    where = {"indexqueue": (
                 "阻塞到了 indexqueue：瓶颈在写盘，先查磁盘空间和 IO，以及转发到其他索引器或第三方的输出。",
                 "indexqueue is blocked: the bottleneck is writing out. Check disk space and I/O first, then any output "
                 "to other indexers or third parties. "),
             "typingqueue": (
                 "阻塞从 typingqueue 开始：多半是 props/transforms 里的正则替换（SEDCMD、TRANSFORMS）太重。",
                 "The blockage starts at typingqueue: regex work in props/transforms (SEDCMD, TRANSFORMS) is probably too heavy. "),
             "aggqueue": (
                 "阻塞从 aggqueue 开始：多半是多行合并（SHOULD_LINEMERGE）或时间戳识别太慢，给 sourcetype 配 LINE_BREAKER 和 TIME_FORMAT。",
                 "The blockage starts at aggqueue: line merging (SHOULD_LINEMERGE) or timestamp detection is probably slow. "
                 "Set LINE_BREAKER and TIME_FORMAT for the sourcetype. "),
             "parsingqueue": (
                 "只有 parsingqueue 阻塞：查断行、字符集配置和瞬时流量。",
                 "Only parsingqueue is blocked: check line breaking, character set settings and traffic bursts. ")}.get(
                 last, ("被阻塞的不是主索引流水线，按队列名查对应的输入或输出。",
                        "The blocked queues are outside the main indexing pipeline: check the input or output they belong to. "))
    return _result(cid, FAIL if worst >= th["queue_fail_pct"] else WARN,
                   f"近 1 小时有 {n} 个队列被阻塞，最严重的 {worst:.0f}% 的时间是满的：数据会延迟进入索引。",
                   {"queues": hit[:20]}, where[0] + "队列会从后往前堵，先处理最靠后的那一个。",
                       en=(f"Blocked queues in the last hour: {n}; the worst was full {worst:.0f}% of the time. Data reaches the index late.",
                       where[1] + "Queues back up from the end, so fix the last blocked one first."))


def check_disk_space(search, th: dict) -> dict:
    cid = "disk_space"
    try:
        rows = search("| rest /services/server/status/partitions-space | eval capacity=tonumber(capacity), "
                      "available=tonumber(coalesce(available, free)) | where capacity>0 "
                      "| eval free_pct=round(available/capacity*100, 1) "
                      # small partitions under the 5000 MB floor can have a high free_pct: keep them too
                      "| eval above_floor=if(available<5000 AND capacity>5000, 0, 1) "
                      "| sort 0 above_floor free_pct | head 50 | table splunk_server mount_point capacity available free_pct")
    except Exception as e:  # noqa: BLE001
        return _unknown(cid, friendly_error(e))
    if not rows:
        return _unknown(cid, ("没有读到分区信息（账号可能缺少相应权限）",
                              "no partition data was returned (your account may lack the capability)"))
    parts = [{"host": x.get("splunk_server"), "mount": x.get("mount_point"),
              "capacity_gb": round(_num(x.get("capacity")) / 1024, 1),
              "available_gb": round(_num(x.get("available")) / 1024, 1),
              "free_pct": _num(x.get("free_pct"))} for x in rows]
    for p in parts:
        # 5000 MB = server.conf minFreeSpace 默认值，低于它 splunkd 停止索引和搜索。
        # 总容量都不到 5000 MB 的（/boot 之类）不是 Splunk 的数据盘，不按这条判。
        under_floor = p["available_gb"] < 5000 / 1024 < p["capacity_gb"]
        p["verdict"] = (FAIL if p["free_pct"] < th["disk_fail_free_pct"] or under_floor
                        else WARN if p["free_pct"] < th["disk_warn_free_pct"] else OK)
    parts.sort(key=lambda p: (-_SEVERITY[p["verdict"]], p["free_pct"]))
    worst = parts[0]["verdict"]
    low = [p for p in parts if p["verdict"] != OK]
    detail = {"partitions": parts[:20]}
    if worst == OK:
        return _result(cid, OK, f"磁盘空间充足，最紧张的分区还剩 {parts[0]['free_pct']:.0f}%。", detail,
                       en=(f"Enough disk space: the tightest partition has {parts[0]['free_pct']:.0f}% free.", ""))
    return _result(cid, worst, f"有 {len(low)} 个分区空间不足，最紧张的只剩 {parts[0]['free_pct']:.0f}%"
                   f"（{parts[0]['available_gb']:.0f} GB）。", detail,
                   "可用空间低于 server.conf 的 minFreeSpace（默认 5000 MB）时，Splunk 会停止索引和搜索。"
                   "用 `| dbinspect index=* | stats sum(sizeOnDiskMB) by index` 找占用最大的索引，再调整保留期或扩容；"
                   "不要手工删除 bucket 目录。",
                       en=(f"Partitions low on space: {len(low)}; the tightest has {parts[0]['free_pct']:.0f}% "
                       f"({parts[0]['available_gb']:.0f} GB) free.",
                       "Splunk stops indexing and searching when free space falls below minFreeSpace in server.conf (5000 MB by "
                       "default). Use `| dbinspect index=* | stats sum(sizeOnDiskMB) by index` to find the largest indexes, then "
                       "change retention or add space. Do not delete bucket directories by hand."))


def check_search_concurrency(rest, search, th: dict) -> dict:
    """This instance only: every host has its own limit, and only ours is known."""
    cid = "search_concurrency"
    try:
        lim = (_entries(rest("/services/server/status/limits/search-concurrency")) or [{}])[0]
        info = (_entries(rest("/services/server/info")) or [{}])[0]
        limit = int(_num(lim.get("max_hist_searches")))
        host = str(info.get("host") or info.get("serverName") or "")
        if limit <= 0 or not re.fullmatch(r"[\w.:-]+", host):
            return _unknown(cid, ("没有读到本机的并发上限",
                              "could not read this instance's concurrency limit"))
        rows = search(f'search index=_internal source=*metrics.log* host="{host}" group=search_concurrency '
                      '"system total" earliest=-24h | stats count as samples max(active_hist_searches) as peak '
                      f"perc95(active_hist_searches) as p95 count(eval(active_hist_searches>={limit})) as at_limit")
    except Exception as e:  # noqa: BLE001
        return _unknown(cid, friendly_error(e))
    x = rows[0] if rows else {}
    n = int(_num(x.get("samples")))
    if not n:
        return _unknown(cid, ("近 24h 没有本机的搜索并发指标",
                              "no search concurrency metrics for this instance in the last 24 h"))
    p95, peak = _num(x.get("p95")), int(_num(x.get("peak")))
    pct = round(p95 / limit * 100, 1)
    detail = {"limit": limit, "peak": peak, "p95": round(p95, 1), "p95_pct": pct,
              "at_limit_pct": round(_num(x.get("at_limit")) / n * 100, 1)}
    if pct < th["concurrency_warn_pct"]:
        return _result(cid, OK, f"近 24h 搜索并发多数时间不超过 {p95:.0f}（上限 {limit}），峰值 {peak}。", detail,
                       en=(f"Search concurrency stayed at or below {p95:.0f} most of the last 24 h (limit {limit}), with a peak of {peak}.", ""))
    return _result(cid, FAIL if pct >= th["concurrency_fail_pct"] else WARN,
                   f"近 24h 搜索并发经常达到上限的 {pct:.0f}%（95 分位 {p95:.0f}，上限 {limit}）：新搜索会排队，计划搜索会被跳过。", detail,
                   "先在「搜索性能」页找耗时最长的搜索优化或错峰，再考虑加 CPU 或搜索头；"
                   "不要只调高 max_searches_per_cpu，CPU 不够时会更慢。",
                       en=(f"Search concurrency often reached {pct:.0f}% of the limit in the last 24 h (95th percentile {p95:.0f}, limit "
                       f"{limit}): new searches queue and scheduled ones are skipped.",
                       "On the Search performance tab, find the longest-running searches and tune or reschedule them, then consider "
                       "more CPU or search heads. Raising max_searches_per_cpu alone makes things slower when CPU is short."))


def check_datamodel_accel(rest, th: dict) -> dict:
    cid = "datamodel_accel"
    try:
        data = rest("/servicesNS/-/-/admin/summarization?by_tstats=1")
    except Exception as e:  # noqa: BLE001
        return _unknown(cid, friendly_error(e))
    models = []
    for e in (data or {}).get("entry") or []:
        c = e.get("content") or {}
        if "summary.complete" not in c:
            continue
        name = str(c.get("summary.id") or e.get("name") or "")
        models.append({"model": name[3:] if name.startswith("DM_") else name,
                       "complete_pct": round(_num(c.get("summary.complete")) * 100, 1),
                       "size_mb": round(_num(c.get("summary.size")) / 1048576, 1),
                       "last_error": str(c.get("summary.last_error") or "")[:200]})
    if not models:
        return _result(cid, OK, "没有启用加速的数据模型。",
                       en=("No accelerated data models.", ""))
    models.sort(key=lambda m: m["complete_pct"])
    behind = [m for m in models if m["complete_pct"] < th["accel_warn_pct"] or m["last_error"]]
    detail = {"models": models[:20]}
    if not behind:
        return _result(cid, OK, f"{len(models)} 个加速的数据模型摘要都已基本建完。", detail,
                       en=(f"Accelerated data models: {len(models)}, all summaries essentially complete.", ""))
    # 只到 warn：刚启用或刚改过模型时，没建完是正常的，这里分不出来。
    return _result(cid, WARN, f"{len(behind)} 个加速的数据模型摘要没有建完或构建报错：只查摘要的检测规则"
                   "（`tstats summariesonly=true`）会漏掉没建完的部分。", detail,
                   "刚启用或刚改过模型时属于正常，等它建完即可。长期不涨就看调度队列是否跳过了 _ACCELERATE_ 开头的搜索、"
                   "搜索并发是否打满，或缩短加速的时间范围。",
                       en=(f"Accelerated data models incomplete or with build errors: {len(behind)}. Detections that read only summaries "
                       "(`tstats summariesonly=true`) miss the part not built yet.",
                       "This is normal just after enabling or changing a model: wait for it to finish. If it stops growing, check "
                       "whether searches starting with _ACCELERATE_ are skipped or concurrency is full, or shorten the acceleration range."))


def _iso(epoch) -> str:
    try:
        return datetime.fromtimestamp(float(epoch), tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except (TypeError, ValueError, OSError, OverflowError):
        return ""


def _internal(e: Exception) -> tuple[str, str]:
    return f"内部错误：{e}", f"internal error: {e}"


def _safe(cid, fn, *a):
    try:
        return fn(*a)
    except Exception as e:  # noqa: BLE001 — one check's bug must not blank the report
        return _unknown(cid, _internal(e))


def run_all(rest, search, conf: dict | None = None, lang: str = "zh") -> dict:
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
        checks.extend([_unknown("ingest_freshness", _internal(e)), _unknown("time_baseline", _internal(e))])
    checks += [
        _safe("forwarders", check_forwarders, search, th),
        _safe("index_queues", check_index_queues, search, th),
        _safe("disk_space", check_disk_space, search, th),
        _safe("search_concurrency", check_search_concurrency, rest, search, th),
        _safe("datamodel_accel", check_datamodel_accel, rest, th),
    ]
    checks = [_in_language(c, lang) for c in checks]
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
    """Titles in both languages: runbooks may be in either, whatever the UI shows."""
    names = [t[c["id"]] for t in (TITLES, TITLES_EN) for c in problems if c.get("id") in t]
    return " ".join(names + [str(c.get("summary") or "") for c in problems])[:500]


def fallback_interpretation(problems: list[dict], lang: str = "zh") -> dict:
    """Model failed → still useful: the checks' own advice, fail first."""
    ordered = sorted(problems, key=lambda c: _VERDICT_ORDER.get(c.get("verdict"), 9))
    n_fail = sum(1 for c in problems if c.get("verdict") == FAIL)
    n_warn = sum(1 for c in problems if c.get("verdict") == WARN)
    en = lang == "en"
    look = "See the details of this check below." if en else "请参考上方检查详情自行核实。"
    return normalize_interpretation({
        "conclusion": (f"Failing checks: {n_fail}, to watch: {n_warn}. See each check below." if en
                       else f"发现 {n_fail} 项异常、{n_warn} 项需注意，详见下方各项结论。"),
        "actions": [{"title": c.get("title", ""), "why": c.get("summary", ""),
                     "how": c.get("advice") or look} for c in ordered[:_ACTIONS_MAX]],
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
        if "summarization" in path:
            return {"entry": [{"name": "tstats:DM_CIM_Web", "content": {"summary.id": "DM_CIM_Web", "summary.complete": 0.4}}]}
        if path.endswith("search-concurrency"):
            return {"entry": [{"content": {"max_hist_searches": 38}}]}
        if path.endswith("server/info"):
            return {"entry": [{"content": {"host": "sh-1"}}]}
        raise RuntimeError("HTTP 403 Forbidden")

    def search_ok(spl):
        if "log_level=ERROR" in spl:
            return [{"component": "TcpInputProc", "count": "250"}]
        if "status=skipped" in spl and "savedsearch_name" in spl:
            return [{"savedsearch_name": "Brute force", "reason": "maxconcurrent", "count": "3"}]
        if "sourcetype=scheduler" in spl:
            return [{"total": "100", "skipped": "3", "success": "97"}]
        if "tcpin_connections" in spl:
            return [{"host": "web-1", "last": str(now - 7200), "silent_min": "120", "is_silent": "1", "total": "4", "silent": "1"},
                    {"host": "web-2", "last": str(now), "silent_min": "0", "is_silent": "0", "total": "4", "silent": "1"}]
        if "group=queue" in spl:
            return [{"host": "idx-1", "name": "typingqueue", "samples": "120", "blocked": "72", "blocked_pct": "60.0"},
                    {"host": "idx-1", "name": "indexqueue", "samples": "120", "blocked": "0", "blocked_pct": "0"}]
        if "partitions-space" in spl:
            return [{"splunk_server": "idx-1", "mount_point": "/", "capacity": "1000000", "available": "100000", "free_pct": "10.0"}]
        if "search_concurrency" in spl:
            return [{"samples": "2880", "peak": "20", "p95": "9", "at_limit": "0"}]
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
    assert len(r["checks"]) == 13 and r["verdict"] == FAIL, r["verdict"]
    assert by["splunkd_health"]["verdict"] == WARN and by["splunkd_health"]["detail"]["features"][0]["feature"] == "Index Processor"
    assert by["indexer_cluster"]["verdict"] == OK and by["indexer_cluster"]["detail"]["mode"] == "standalone"
    assert by["license_usage"]["verdict"] == WARN and by["license_usage"]["detail"]["pools"][0]["used_pct"] == 90.0
    assert by["internal_errors"]["verdict"] == WARN  # conf threshold 100 applied
    assert by["scheduler_skipped"]["verdict"] == OK and by["scheduler_skipped"]["detail"]["skipped_pct"] == 3.0
    assert by["kvstore"]["verdict"] == OK
    assert by["ingest_freshness"]["verdict"] == FAIL  # linux_secure 30h stale; "rare" too small to count
    assert [s["sourcetype"] for s in by["ingest_freshness"]["detail"]["sourcetypes"]] == ["linux_secure", "pan:traffic"]
    assert by["time_baseline"]["verdict"] == WARN and by["time_baseline"]["detail"]["ahead"][0]["sourcetype"] == "pan:traffic"
    assert by["forwarders"]["verdict"] == WARN
    assert [f["host"] for f in by["forwarders"]["detail"]["silent_forwarders"]] == ["web-1"]
    assert by["index_queues"]["verdict"] == FAIL and "typingqueue" in by["index_queues"]["advice"]
    assert by["disk_space"]["verdict"] == WARN and by["search_concurrency"]["verdict"] == OK
    assert by["datamodel_accel"]["verdict"] == WARN and by["datamodel_accel"]["detail"]["models"][0]["model"] == "CIM_Web"
    assert r["counts"] == {OK: 4, WARN: 7, FAIL: 2, UNKNOWN: 0}, r["counts"]

    # every probe failing → all unknown, never raises
    def boom(*_a):
        raise RuntimeError("HTTP 403 Forbidden")
    r2 = run_all(boom, boom)
    assert all(c["verdict"] == UNKNOWN for c in r2["checks"]) and r2["verdict"] == UNKNOWN
    assert "权限不足" in r2["checks"][0]["summary"]

    fb = fallback_interpretation(problem_checks(r))
    assert {a["title"] for a in fb["actions"][:2]} == {"数据接入新鲜度", "索引队列"} and len(fb["actions"]) == 5
    assert normalize_interpretation({"conclusion": "x" * 400, "actions": [{"no": 1}, {"title": "t"}]})["actions"] == [
        {"title": "t", "why": "", "how": ""}]
    print("copilot_platform demo OK")


if __name__ == "__main__":
    demo()
