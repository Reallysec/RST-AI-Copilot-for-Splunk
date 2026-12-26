# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""KV persistence for auto-triage runs produced by the copilot_triage alert
action. One record = one alert-action firing (a clustered+rated result set)."""

import json
import time

import splunk.rest as rest

from copilot_kvstore import kv_sort
from copilot_syskey import system_key

APP_NAME = "rst_splunk_ai_copilot"
COLLECTION = "copilot_triage_results"


def _coll_url(suffix=""):
    return f"/servicesNS/nobody/{APP_NAME}/storage/collections/data/{COLLECTION}{suffix}"


def action_key(ts, cluster_id) -> str:
    """每簇动作（ack/dismiss）的稳定标识。int() 截秒 → 与前端 Math.floor(run.ts) 对齐。
    格式只此一处，写端点与读回都用它，杜绝前后端漂移。
    # ponytail: 同秒同 cluster_id 撞车概率可忽略；真要唯一再拼 search_name。"""
    return f"{int(float(ts))}:{cluster_id}"


def _action_map(session_key) -> dict:
    """triage_action 审计事件 → {case_key: latest(status)}。取数失败/无搜索 → 空（run 照旧显示，无标注）。"""
    try:
        from copilot_schema import oneshot
        rows = oneshot(session_key,
                       "search index=_internal sourcetype=copilot:audit operation=triage_action "
                       "earliest=-90d | stats latest(status) as status by case_key", 0)
    except Exception:
        return {}
    return {r.get("case_key"): r.get("status") for r in rows
            if r.get("case_key") and r.get("status") in ("ack", "dismiss")}


def save_run(session_key, search_name, owner, clusters, meta) -> bool:
    rec = {
        "ts": time.time(),
        "search_name": search_name or "",
        "owner": owner or "",
        "total_alerts": int(meta.get("total_alerts", 0) or 0),
        "total_clusters": int(meta.get("total_clusters", 0) or 0),
        "engine": meta.get("engine", "") or "",
        "clusters": json.dumps(clusters, ensure_ascii=False),
    }
    try:
        rest.simpleRequest(_coll_url(), sessionKey=system_key(session_key), method="POST",
                           jsonargs=json.dumps(rec), raiseAllErrors=True)
        return True
    except Exception:
        return False


def list_runs(session_key, limit=100) -> list:
    try:
        # sort=-ts: fetch the NEWEST runs. Without it the KV store returns the
        # oldest `limit` records (ascending _key), so past `limit` total runs the
        # endpoint would show ancient runs and silently drop every recent one —
        # the in-memory reverse-sort below can only reorder what was fetched.
        _r, content = rest.simpleRequest(
            _coll_url(), sessionKey=system_key(session_key), method="GET",
            getargs={"limit": str(limit), "sort": kv_sort("-ts")}, raiseAllErrors=True)
        rows = json.loads(content) if content else []
    except Exception:
        return []
    out = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        try:
            clusters = json.loads(r.get("clusters", "[]"))
        except Exception:
            clusters = []
        out.append({
            "ts": r.get("ts", 0),
            "search_name": r.get("search_name", ""),
            "owner": r.get("owner", ""),
            "total_alerts": r.get("total_alerts", 0),
            "total_clusters": r.get("total_clusters", 0),
            "engine": r.get("engine", ""),
            "clusters": clusters,
        })
    out.sort(key=lambda x: x.get("ts", 0), reverse=True)
    return _annotate_actions(session_key, out)


def _annotate_actions(session_key, out) -> list:
    # 每簇 ack/dismiss 标注（一次审计搜索，全部 runs 共用）。
    amap = _action_map(session_key)
    if amap:
        for run in out:
            for c in run["clusters"]:
                st = amap.get(action_key(run["ts"], c.get("cluster_id")))
                if st:
                    c["action"] = st
    return out
