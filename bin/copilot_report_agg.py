# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Security-ops report aggregations for Splunk. One function per data source;
each try/excepts to an empty struct so the report never fails as a whole.

Data sources (only what the Splunk app populates today):
  activity / usage  -> index=_internal sourcetype=copilot:audit  (SPL stats)
  triage            -> copilot_triage_results KV (real alert clusters)
  baseline          -> baseline runs/results KV (placeholder until M6)

Splunk-native translation of the Elastic report_agg.py: ES date_histogram/terms
aggs become SPL `bin`/`stats`; es.search becomes an injected `search(spl, count)`
callable (default binds copilot_schema.oneshot). Injection keeps this module
offline-testable — the self-check passes a fake search + fake KV.

No top-level splunk import: search + KV are injected, so `python copilot_report_agg.py`
runs the demo without a Splunk runtime.
"""

from __future__ import annotations

from copilot_analysis import report_title
from copilot_report_render import severity_rows

# JSON audit events are written to a file monitored into _internal with no
# props.conf, so `| spath` extracts the fields (operation/severity/refused/...).
_AUDIT_BASE = "search index=_internal sourcetype=copilot:audit"
_SPATH = "| spath"


def _window(earliest: str, latest: str) -> str:
    return f'{_AUDIT_BASE} earliest="{earliest}" latest="{latest}" {_SPATH}'


def _int(v) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


# --- activity: AI analysis calls (investigate / triage / explain / ...) ------

def _empty_activity() -> dict:
    return {"total": 0, "by_operation": [], "timeline": [],
            "severity": severity_rows({}), "high_ratio": 0.0}


def activity_aggregate(search, earliest: str, latest: str, interval: str) -> dict:
    """`search(spl, count) -> list[dict]`. interval e.g. '1h' / '1d'."""
    out = _empty_activity()
    win = _window(earliest, latest)

    try:
        rows = search(f"{win} | stats count as c by operation", 0)
    except Exception:
        return out  # audit unreachable -> all-empty (never break the report)
    by_op = [{"operation": r.get("operation") or "unknown", "count": _int(r.get("c"))}
             for r in rows]
    by_op.sort(key=lambda x: -x["count"])
    out["by_operation"] = by_op
    out["total"] = sum(x["count"] for x in by_op)

    try:
        tl = search(f"{win} | bin _time span={interval} | stats count as c by _time | sort _time", 0)
        out["timeline"] = [{"ts": r.get("_time"), "count": _int(r.get("c"))} for r in tl]
    except Exception:
        pass

    try:
        sv = search(f"{win} operation=investigate | stats count as c by severity", 0)
    except Exception:
        sv = []
    by_sev = {r.get("severity"): _int(r.get("c")) for r in sv if r.get("severity")}
    out["severity"] = severity_rows(by_sev)
    inv_total = sum(by_sev.values())
    high = sum(by_sev.get(s, 0) for s in ("critical", "high"))
    out["high_ratio"] = round(high / inv_total, 2) if inv_total else 0.0
    return out


# --- usage: success rate / latency / per-action / top users ------------------

def _empty_usage() -> dict:
    return {"total": 0, "success": 0, "fail": 0, "success_rate": 0.0,
            "by_action": [], "top_users": [], "top_indexes": [],
            "avg_duration_ms": None, "unique_users": 0}


_FAIL_EVAL = 'eval _fail=if(refused="true" OR isnotnull(error), 1, 0)'


def usage_aggregate(search, earliest: str, latest: str) -> dict:
    out = _empty_usage()
    win = _window(earliest, latest)

    try:
        rows = search(
            f"{win} | {_FAIL_EVAL} | stats count as total, sum(_fail) as fail, "
            f"avg(latency_ms) as avg_ms, dc(user) as uu", 0)
    except Exception:
        return out
    if rows:
        r = rows[0]
        total = _int(r.get("total"))
        fail = _int(r.get("fail"))
        out["total"] = total
        out["fail"] = fail
        out["success"] = max(0, total - fail)
        rate_total = max(total, out["success"] + fail)
        out["success_rate"] = min(1.0, out["success"] / rate_total) if rate_total else 0.0
        avg = r.get("avg_ms")
        out["avg_duration_ms"] = int(float(avg)) if avg not in (None, "") else None
        out["unique_users"] = _int(r.get("uu"))

    try:
        acts = search(
            f"{win} | {_FAIL_EVAL} | stats count as c, sum(_fail) as f by operation "
            f"| sort -c | head 20", 0)
        out["by_action"] = [
            {"action": r.get("operation") or "unknown", "count": _int(r.get("c")),
             "fail": _int(r.get("f")), "success": max(0, _int(r.get("c")) - _int(r.get("f")))}
            for r in acts]
    except Exception:
        pass

    try:
        users = search(f"{win} | stats count as c by user | sort -c | head 10", 0)
        out["top_users"] = [{"user": r.get("user") or "unknown", "count": _int(r.get("c"))}
                            for r in users if r.get("user")]
    except Exception:
        pass

    # Only handlers that record an `index=` field (nl2spl / preview) show up here;
    # the rest of the audit stream has no index and the card renders 无数据.
    try:
        idx = search(f"{win} | stats count as c by index | sort -c | head 10", 0)
        out["top_indexes"] = [{"index": r.get("index"), "count": _int(r.get("c"))}
                              for r in idx if r.get("index")]
    except Exception:
        pass
    return out


# --- alerts: ES notable events (index=notable, or copilot.conf [alerts] index) --
# Splunk translation of the Elastic alerts_aggregate (ES date_histogram / terms
# over .alerts-security.alerts-*). Field names follow ES notable (rule_name /
# urgency / src / dest / user); non-ES indexes fall back to sourcetype / medium
# so a demo index still yields a report.

def _empty_alerts() -> dict:
    return {"total": 0, "timeline": [], "by_origin": {"poll": 0, "webhook": 0},
            "severity": severity_rows({}), "top_rules": [], "top_entities": []}


# ES writes `informational`; the app's severity scale (SEV_ORDER) says `info`.
_ALERT_NORM = ('| eval severity=replace(lower(coalesce(severity, urgency, "medium")), "^informational$", "info"), '
               'rule_name=coalesce(rule_name, search_name, sourcetype)')


def alerts_aggregate(search, earliest: str, latest: str, interval: str, index: str = "notable") -> dict:
    out = _empty_alerts()
    base = f'search index="{index}" earliest="{earliest}" latest="{latest}"'

    try:
        rows = search(f"{base} {_ALERT_NORM} | stats count as c by severity", 0)
    except Exception:
        return out  # index missing / unreadable -> empty, never break the report
    by_sev = {r.get("severity"): _int(r.get("c")) for r in rows if r.get("severity")}
    out["severity"] = severity_rows(by_sev)
    out["total"] = sum(by_sev.values())
    # Splunk has no webhook ingest path — every notable is picked up by polling.
    out["by_origin"] = {"poll": out["total"], "webhook": 0}
    if not out["total"]:
        return out

    try:
        tl = search(f"{base} | bin _time span={interval} | stats count as c by _time | sort _time", 0)
        out["timeline"] = [{"ts": r.get("_time"), "count": _int(r.get("c"))} for r in tl]
    except Exception:
        pass

    try:
        rules = search(f"{base} {_ALERT_NORM} | stats count as c, mode(severity) as sev by rule_name "
                       f"| sort -c | head 10", 0)
        out["top_rules"] = [{"rule_name": r.get("rule_name"), "count": _int(r.get("c")),
                             "severity": r.get("sev") or ""} for r in rules if r.get("rule_name")]
    except Exception:
        pass

    try:
        # mvappend drops nulls, so an event carrying only `src` contributes one row.
        ents = search(
            f'{base} | eval ent=mvappend("src="+src, "dest="+dest, "user="+user) '
            f'| mvexpand ent | rex field=ent "^(?<field>[^=]+)=(?<value>.+)$" '
            f"| stats count as c by field, value | sort -c | head 10", 0)
        out["top_entities"] = [{"value": r.get("value"), "field": r.get("field"), "count": _int(r.get("c"))}
                               for r in ents if r.get("value")]
    except Exception:
        pass
    return out


def enrich_entities(entities: list, lookup) -> list:
    """`lookup(field, value) -> ctx|None` (copilot_enrich.resolve bound by the
    caller). Best-effort: a failed lookup leaves the three asset fields None."""
    out = []
    for e in entities:
        row = {**e, "business_name": None, "criticality": None, "owner": None}
        try:
            ctx = lookup(e.get("field"), e.get("value")) or {}
        except Exception:
            ctx = {}
        for k in ("business_name", "criticality", "owner"):
            if ctx.get(k):
                row[k] = ctx[k]
        out.append(row)
    return out


# --- analysis: archived investigations / triages (copilot_analysis KV) ------

def _empty_analysis() -> dict:
    return {"total": 0, "by_kind": {"triage": 0, "investigation": 0},
            "high_ratio": 0.0, "top_topics": []}


def analysis_activity(kv, start_epoch: float, end_epoch: float, coll: str = "copilot_analysis") -> dict:
    out = _empty_analysis()
    try:
        rows = kv.query(coll, query={"created_at": {"$gte": start_epoch, "$lte": end_epoch}}, limit=1000)
    except Exception:
        return out
    rows = rows or []
    out["total"] = len(rows)
    if not rows:
        return out
    kinds: dict[str, int] = {}
    topics: dict[str, int] = {}
    high = 0
    for r in rows:
        k = str(r.get("kind") or "unknown")
        kinds[k] = kinds.get(k, 0) + 1
        if str(r.get("severity") or "").lower() in ("high", "critical"):
            high += 1
        t = report_title(r)
        if t:
            topics[t] = topics.get(t, 0) + 1
    # the Elastic edition keys the two it charts; extra kinds (incident / explain) ride along.
    out["by_kind"] = {"triage": kinds.get("triage", 0), "investigation": kinds.get("investigation", 0),
                      **{k: v for k, v in kinds.items() if k not in ("triage", "investigation")}}
    out["high_ratio"] = round(high / len(rows), 2)
    out["top_topics"] = [t for t, _ in sorted(topics.items(), key=lambda kv: -kv[1])[:5]]
    return out


# --- triage: real alert clusters from copilot_triage_results KV --------------

def _empty_triage() -> dict:
    return {"runs": 0, "total_alerts": 0, "total_clusters": 0,
            "by_severity": severity_rows({}), "likely_fp": 0,
            "top_clusters": [], "top_entities": []}


def triage_summary(runs: list, start_epoch: float, end_epoch: float, top_n: int = 8) -> dict:
    """`runs` = copilot_triage_results.list_runs() output (each has ts +
    parsed `clusters`). Pure aggregation over the runs within the window."""
    out = _empty_triage()
    windowed = [r for r in (runs or []) if start_epoch <= float(r.get("ts") or 0) <= end_epoch]
    if not windowed:
        return out
    out["runs"] = len(windowed)
    out["total_alerts"] = sum(_int(r.get("total_alerts")) for r in windowed)

    sev: dict[str, int] = {}
    fp = 0
    ent: dict[str, int] = {}
    all_clusters: list[dict] = []
    for r in windowed:
        for c in (r.get("clusters") or []):
            if not isinstance(c, dict):
                continue
            all_clusters.append(c)
            s = (c.get("severity") or "info").lower()
            sev[s] = sev.get(s, 0) + 1
            if c.get("is_likely_fp"):
                fp += 1
            e = str(c.get("entity") or "").strip()
            if e:
                ent[e] = ent.get(e, 0) + 1

    out["total_clusters"] = len(all_clusters)
    out["by_severity"] = severity_rows(sev)
    out["likely_fp"] = fp

    from copilot_report_render import SEV_ORDER
    rank = {s: i for i, s in enumerate(SEV_ORDER)}
    top = sorted(all_clusters,
                 key=lambda c: (rank.get((c.get("severity") or "info").lower(), 99),
                                -_int(c.get("count"))))[:top_n]
    out["top_clusters"] = [{
        "entity_field": c.get("entity_field"), "entity": c.get("entity"),
        "count": _int(c.get("count")), "severity": c.get("severity"),
        "attack_intent": c.get("attack_intent"), "recommendation": c.get("recommendation"),
    } for c in top]
    out["top_entities"] = [{"value": k, "count": v}
                           for k, v in sorted(ent.items(), key=lambda kv: -kv[1])[:top_n]]
    return out


# --- baseline: KV runs/results (empty until M6 baseline patrol ships) --------

def _empty_baseline() -> dict:
    return {"run_at": None, "pass_rate": None, "by_verdict": {}, "top_fails": []}


def baseline_compliance(kv, results_coll: str = "copilot_baseline_results") -> dict:
    """Latest baseline run + its results from KV. `kv` is a KVStore; returns the
    empty struct (rendered as '暂无基线巡检数据') when no runs exist."""
    from copilot_report_render import SEV_ORDER
    out = _empty_baseline()
    # The same "latest run" the baseline page shows (copilot_baseline_store sorts
    # in Python: runs written while finished_at was mistyped carry none).
    from copilot_baseline_store import latest_run
    run = latest_run(kv)
    if not run:
        return out
    run_id = run.get("run_id")
    try:
        results = kv.query(results_coll, query={"run_id": run_id}, limit=1000)
    except Exception:
        results = []

    by_verdict: dict[str, int] = {}
    fails: list[dict] = []
    for r in results or []:
        v = str(r.get("verdict") or "unknown")
        by_verdict[v] = by_verdict.get(v, 0) + 1
        if v != "pass":
            fails.append({"rule_id": r.get("rule_id"), "host": r.get("host"),
                          "severity": r.get("severity") or "info"})
    passed = by_verdict.get("pass", 0)
    failed = by_verdict.get("fail", 0)
    fails.sort(key=lambda f: SEV_ORDER.index(f["severity"]) if f["severity"] in SEV_ORDER else len(SEV_ORDER))
    # Prefer the run's canonical compliance score (pass/(pass+fail), excludes
    # error/manual); fall back to recomputing from results if absent.
    score = run.get("score")
    if score is None:
        denom = passed + failed
        score = round(passed / denom * 100, 1) if denom else None
    out.update({
        "run_at": run.get("finished_at"),
        "pass_rate": score,
        "by_verdict": by_verdict, "top_fails": fails[:10],
    })
    return out


def demo():
    """Offline self-check: fake search callable + fake triage runs + fake KV."""
    calls = []

    def fake_search(spl, count):
        calls.append(spl)
        if "by operation" in spl and "_fail" not in spl and "stats count as c by operation" in spl:
            return [{"operation": "investigate", "c": "8"}, {"operation": "triage", "c": "4"}]
        if "bin _time" in spl:
            return [{"_time": "t1", "c": "2"}, {"_time": "t2", "c": "10"}]
        if "operation=investigate" in spl and "by severity" in spl:
            return [{"severity": "high", "c": "3"}, {"severity": "medium", "c": "5"}]
        if "dc(user) as uu" in spl:
            return [{"total": "12", "fail": "1", "avg_ms": "1840.6", "uu": "3"}]
        if "_fail) as f by operation" in spl:
            return [{"operation": "investigate", "c": "8", "f": "1"}]
        if "by user" in spl:
            return [{"user": "analyst1", "c": "7"}]
        return []

    act = activity_aggregate(fake_search, "-24h", "now", "1h")
    assert act["total"] == 12, act
    assert act["by_operation"][0]["operation"] == "investigate"
    assert [b["count"] for b in act["timeline"]] == [2, 10]
    assert act["high_ratio"] == round(3 / 8, 2), act["high_ratio"]  # only investigate severities

    use = usage_aggregate(fake_search, "-24h", "now")
    assert use["total"] == 12 and use["fail"] == 1 and use["success"] == 11
    assert abs(use["success_rate"] - 11 / 12) < 1e-6, use["success_rate"]
    assert use["avg_duration_ms"] == 1840
    assert use["by_action"][0] == {"action": "investigate", "count": 8, "fail": 1, "success": 7}

    # activity fails closed when search raises
    def boom(spl, count):
        raise RuntimeError("es down")
    assert activity_aggregate(boom, "-24h", "now", "1h")["total"] == 0

    runs = [
        {"ts": 1000, "total_alerts": 100, "clusters": [
            {"severity": "high", "count": 40, "entity": "10.0.0.5", "entity_field": "src_ip",
             "attack_intent": "brute_force", "recommendation": "封禁", "is_likely_fp": False},
            {"severity": "low", "count": 3, "entity": "10.0.0.5", "is_likely_fp": True}]},
        {"ts": 50, "total_alerts": 999, "clusters": [{"severity": "critical", "count": 1}]},  # out of window
    ]
    tr = triage_summary(runs, start_epoch=500, end_epoch=2000)
    assert tr["runs"] == 1 and tr["total_alerts"] == 100, tr
    assert tr["total_clusters"] == 2 and tr["likely_fp"] == 1
    assert tr["top_clusters"][0]["severity"] == "high"  # high sorts before low
    assert tr["top_entities"][0] == {"value": "10.0.0.5", "count": 2}

    class FakeKV:
        def query(self, coll, query=None, sort=None, limit=None):
            if coll == "copilot_baseline_runs":
                return [{"run_id": "r0"}, {"run_id": "r1", "finished_at": "2026-07-12T00:00:00Z"}]
            return [{"run_id": "r1", "verdict": "pass"}, {"run_id": "r1", "verdict": "fail",
                    "rule_id": "CIS-1", "host": "db01", "severity": "high"}]
    bl = baseline_compliance(FakeKV())
    assert bl["pass_rate"] == 50.0 and bl["top_fails"][0]["rule_id"] == "CIS-1", bl

    assert baseline_compliance(type("K", (), {"query": lambda *a, **k: []})())["run_at"] is None

    def fake_alerts(spl, count):
        if "by severity" in spl:
            return [{"severity": "high", "c": "3"}, {"severity": "low", "c": "1"}]
        if "bin _time" in spl:
            return [{"_time": "t1", "c": "4"}]
        if "by rule_name" in spl:
            return [{"rule_name": "Brute Force", "c": "3", "sev": "high"}]
        if "by field, value" in spl:
            return [{"field": "src", "value": "10.0.0.5", "c": "3"}]
        return []
    al = alerts_aggregate(fake_alerts, "-24h", "now", "1h", index="rst_demo")
    assert al["total"] == 4 and al["by_origin"] == {"poll": 4, "webhook": 0}, al
    assert al["top_rules"][0]["severity"] == "high"
    assert al["top_entities"][0] == {"value": "10.0.0.5", "field": "src", "count": 3}
    assert alerts_aggregate(boom, "-24h", "now", "1h")["total"] == 0
    ents = enrich_entities(al["top_entities"], lambda f, v: {"business_name": "边界防火墙", "criticality": "high"})
    assert ents[0]["business_name"] == "边界防火墙" and ents[0]["owner"] is None
    assert enrich_entities(al["top_entities"], boom)[0]["criticality"] is None  # lookup failure tolerated

    class AnalysisKV:
        def query(self, coll, query=None, sort=None, limit=None):
            return [{"kind": "investigation", "severity": "high", "title": "SSH 爆破"},
                    {"kind": "triage", "severity": "low", "title": "SSH 爆破"},
                    {"kind": "incident", "severity": "critical", "title": "横向移动"},
                    {"kind": "triage", "title": "Triage", "subject": '{"type": "triage", "value": "2 clusters"}'},
                    {"kind": "triage", "title": "2 个 cluster 分诊"}]
    an = analysis_activity(AnalysisKV(), 0, 1)
    assert an["total"] == 5 and an["by_kind"]["investigation"] == 1 and an["by_kind"]["incident"] == 1
    assert an["high_ratio"] == round(2 / 5, 2) and an["top_topics"][:2] == ["SSH 爆破", "分诊 2 个聚类"], an
    assert analysis_activity(type("K", (), {"query": boom})(), 0, 1)["total"] == 0
    print("copilot_report_agg self-check OK")


if __name__ == "__main__":
    demo()
