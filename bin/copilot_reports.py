# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Operational report generator + tick-driven scheduler (daily / weekly / monthly).

Splunk port of the Elastic reports.py + report_scheduler.py. The Elastic version
ran an in-process asyncio loop; here the periodic patrol is driven by
copilot_tick.py (scripted input) through the Enterprise scheduler
(ee/report_scheduler.py), which fires once per calendar boundary, idempotent via
the `reports` KV collection's `_key = "{period}-{boundary}"`. This module keeps
what manual reports and the archive need.

Aggregation lives in copilot_report_agg; rendering in copilot_report_render.
Both are injected/offline-testable, so this module's demo runs without Splunk.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone

import copilot_report_agg as agg
import copilot_report_render as render

REPORTS_COLL = "copilot_reports"

# period -> (label, window seconds)
PERIODS = {
    "daily": ("过去 24 小时", 86400),
    "weekly": ("过去 7 天", 604800),
    "monthly": ("过去 30 天", 2592000),
}
_PERIOD_LABELS_EN = {"daily": "last 24 hours", "weekly": "last 7 days", "monthly": "last 30 days"}


def period_label(period: str, lang: str = "zh") -> str:
    if lang == "en":
        return _PERIOD_LABELS_EN.get(period, period)
    return PERIODS.get(period, (period,))[0]


def norm_lang(value) -> str:
    """Request / conf language -> 'zh' | 'en'; anything else falls back to zh."""
    v = str(value or "").strip().lower()
    return v if v in render.LANGS else "zh"


def report_language(session_key) -> str:
    """copilot.conf [reports] language= for scheduled archives (default zh)."""
    try:
        import splunk.entity as entity
        ent = entity.getEntity("configs/conf-copilot", "reports", namespace="rst_splunk_ai_copilot",
                               owner="nobody", sessionKey=session_key)
        return norm_lang(ent.get("language"))
    except Exception:
        return "zh"


def boundary_key(period: str, now_epoch: float) -> str:
    dt = datetime.fromtimestamp(now_epoch, timezone.utc)
    if period == "daily":
        return dt.strftime("%Y-%m-%d")
    if period == "weekly":
        return dt.strftime("%G-W%V")  # ISO year-week
    return dt.strftime("%Y-%m")  # monthly


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def _spl_time(epoch: float) -> str:
    """earliest=/latest= value in Splunk's documented %m/%d/%Y:%H:%M:%S form.
    ISO-8601 (with or without a UTC offset) is rejected by the time-term parser
    (`Invalid value "…" for time term 'earliest'`) — every windowed SPL used to
    fail on that and the aggregates silently degraded to zeros. The form carries
    no zone and is read in the searching user's timezone, so it is rendered in
    the splunkd process zone (= server default) here."""
    return datetime.fromtimestamp(epoch, timezone.utc).astimezone().strftime("%m/%d/%Y:%H:%M:%S")


def alerts_index(session_key) -> str:
    """copilot.conf [alerts] index= (default `notable`, the ES notable index).
    A box without Enterprise Security points this at whatever holds its alerts."""
    try:
        import splunk.entity as entity
        ent = entity.getEntity("configs/conf-copilot", "alerts", namespace="rst_splunk_ai_copilot",
                               owner="nobody", sessionKey=session_key)
        return (ent.get("index") or "").strip() or "notable"
    except Exception:
        return "notable"


def generate(session_key, period: str = "daily", *, now_epoch: float | None = None,
             start_epoch: float | None = None, license_status: str | None = None,
             lang: str = "zh") -> dict:
    """Build one report. Returns {period,label,generated_at,start_at,end_at,
    markdown,summary,license_status}. Each aggregation degrades to empty on error
    (see copilot_report_agg), so a partial data outage still yields a report.

    `start_epoch` = custom window start (the UI's time-range picker). With it,
    `period` only picks the chart bucket size — re-derived from the span, as
    the Elastic edition does, so a 30-day window is not bucketed by the hour.

    summary shape = the Elastic edition's tiered {exec, alerts, analysis, baseline, audit} (the
    ReportsPage reads exactly that) + this app's {triage, usage} which the
    Feishu / webhook report cards already render.

    `lang` (zh | en) picks the markdown language. `activity` is returned too so
    an archive can be re-rendered in another language later (render_archived)."""
    if period not in PERIODS:
        raise ValueError(f"unknown period '{period}'; expected daily / weekly / monthly")
    from copilot_schema import oneshot
    from copilot_kvstore import KVStore
    from copilot_triage_results import list_runs

    lang = norm_lang(lang)
    window = PERIODS[period][1]
    label = period_label(period, lang)
    now = time.time() if now_epoch is None else now_epoch
    if start_epoch is not None:
        if start_epoch >= now:
            raise ValueError("start_after_end")
        start = start_epoch
        span = now - start
        period = "daily" if span <= 2 * 86400 else "weekly" if span <= 10 * 86400 else "monthly"
        label = f"{datetime.fromtimestamp(start, timezone.utc):%Y-%m-%d %H:%M} → " \
                f"{datetime.fromtimestamp(now, timezone.utc):%Y-%m-%d %H:%M}"
    else:
        start = now - window
    interval = render.bucket_interval(period)
    kv = KVStore(session_key)

    def search(spl, count):
        return oneshot(session_key, spl, count=count)

    e, l = _spl_time(start), _spl_time(now)
    activity = agg.activity_aggregate(search, e, l, interval)
    usage = agg.usage_aggregate(search, e, l)
    try:
        triage = agg.triage_summary(list_runs(session_key, limit=200), start, now)
    except Exception:
        triage = agg._empty_triage()
    baseline = agg.baseline_compliance(kv)
    alerts = agg.alerts_aggregate(search, e, l, interval, index=alerts_index(session_key))

    def lookup(field, value):
        import copilot_enrich
        return copilot_enrich.resolve({field: value}, session_key, kv)
    alerts["top_entities"] = agg.enrich_entities(alerts["top_entities"], lookup)
    analysis = agg.analysis_activity(kv, start, now)

    sev = {r["severity"]: r["count"] for r in alerts["severity"]}
    exec_kpi = {
        "alerts_total": alerts["total"],
        "high_critical": sev.get("critical", 0) + sev.get("high", 0),
        "entities": len(alerts["top_entities"]),
        "analyzed": analysis["total"],
    }
    audit = {"total": usage["total"], "success_rate": usage["success_rate"],
             "by_action": [{"action": a["action"], "count": a["count"]} for a in usage["by_action"]],
             "top_indexes": usage["top_indexes"], "top_users": usage["top_users"]}

    ctx = {
        "label": label, "period": period,
        # generated_at is the real wall clock even when the window is in the past
        # (custom range / catch-up tick) — the archive sorts and the pill reads it.
        "generated_at": _iso(time.time()), "start_at": _iso(start), "end_at": _iso(now),
        "license_status": license_status,
        "exec": exec_kpi, "alerts": alerts, "analysis": analysis,
        "activity": activity, "triage": triage, "baseline": baseline, "usage": usage,
    }
    return {
        "period": period, "label": label,
        "generated_at": ctx["generated_at"], "start_at": ctx["start_at"], "end_at": ctx["end_at"],
        "markdown": render.assemble_markdown(ctx, lang), "lang": lang, "activity": activity,
        "summary": {"exec": exec_kpi, "alerts": alerts, "analysis": analysis, "baseline": baseline,
                    "audit": audit, "triage": triage, "usage": usage},
        "license_status": license_status,
    }


def health_snapshot(license_status: str | None = None) -> dict:
    """Two facts the archive list shows per run. KV write is implied by the
    archive itself; the audit log is always-on (index=_internal) in this app."""
    return {"store_write": "ok", "audit_enabled": True, "license_status": license_status}


def security_triage(summary: dict | None) -> dict | None:
    """History-row badge, the Elastic edition's `security_triage` shape, from summary.triage."""
    t = (summary or {}).get("triage") or {}
    if not t.get("runs"):
        return None
    return {"total_alerts": t.get("total_alerts", 0), "total_clusters": t.get("total_clusters", 0),
            "severity_counts": {r["severity"]: r["count"] for r in (t.get("by_severity") or [])},
            "likely_fp": t.get("likely_fp", 0)}


def _archive_doc(period, key, report, status, now):
    return {
        "_key": f"{period}-{key}", "period": period, "boundary_key": key,
        "status": status, "ts": now, "generated_at": report.get("generated_at") if report else _iso(now),
        "start_at": report.get("start_at") if report else None,
        "end_at": report.get("end_at") if report else None,
        "markdown": report.get("markdown") if report else "",
        "lang": report.get("lang") if report else None,
        "activity": report.get("activity") if report else None,
        "summary": report.get("summary") if report else None,
        "license_status": report.get("license_status") if report else None,
        "health": health_snapshot(report.get("license_status")) if report else None,
        "security_triage": security_triage(report.get("summary")) if report else None,
    }


def render_archived(doc: dict, lang: str) -> dict:
    """Archive row with markdown in `lang`. Archives that store the structured
    data (summary + activity, written since 2.0.11) are re-rendered; older ones
    only have the stored markdown and come back unchanged."""
    lang = norm_lang(lang)
    summary, activity = doc.get("summary"), doc.get("activity")
    if lang == doc.get("lang") or not isinstance(summary, dict) or not isinstance(activity, dict):
        return doc
    ctx = {**summary, "activity": activity, "period": doc.get("period"),
           "label": period_label(doc.get("period"), lang), "generated_at": doc.get("generated_at"),
           "start_at": doc.get("start_at"), "end_at": doc.get("end_at"),
           "license_status": doc.get("license_status")}
    try:
        return {**doc, "markdown": render.assemble_markdown(ctx, lang), "lang": lang}
    except Exception:  # a malformed archive still shows its stored markdown
        return doc


def demo():
    """Offline self-check: boundary keys + generate() over injected fakes."""
    assert boundary_key("daily", 0) == "1970-01-01"
    assert boundary_key("monthly", 0) == "1970-01"
    assert boundary_key("weekly", 0).startswith("1970-W")
    assert _spl_time(0).count("/") == 2 and _spl_time(0).count(":") == 3, _spl_time(0)  # %m/%d/%Y:%H:%M:%S

    # generate() with a monkeypatched search/KV/list_runs — no Splunk needed.
    import sys
    import types

    fake_schema = types.ModuleType("copilot_schema")
    fake_schema.oneshot = lambda sk, spl, count=0: (
        [{"operation": "investigate", "c": "3"}] if "by operation" in spl and "_fail" not in spl
        else [{"total": "3", "fail": "0", "avg_ms": "500", "uu": "1"}] if "dc(user)" in spl
        else [])
    fake_kv_mod = types.ModuleType("copilot_kvstore")
    fake_kv_mod.KVStore = lambda sk: type("K", (), {"query": lambda *a, **k: []})()
    fake_tr = types.ModuleType("copilot_triage_results")
    fake_tr.list_runs = lambda sk, limit=200: [
        {"ts": time.time() - 3600, "total_alerts": 50,
         "clusters": [{"severity": "high", "count": 40, "entity": "1.2.3.4", "entity_field": "src_ip",
                       "attack_intent": "scan", "recommendation": "block", "is_likely_fp": False}]}]
    for name, mod in (("copilot_schema", fake_schema), ("copilot_kvstore", fake_kv_mod),
                      ("copilot_triage_results", fake_tr)):
        sys.modules[name] = mod

    rep = generate("SK", "daily")
    assert rep["period"] == "daily"
    assert "安全运营报告" in rep["markdown"]
    assert "scan" in rep["markdown"]  # real triage cluster surfaced
    assert rep["summary"]["audit"]["total"] == 3
    assert rep["summary"]["exec"] == {"alerts_total": 0, "high_critical": 0, "entities": 0, "analyzed": 0}
    assert rep["summary"]["alerts"]["severity"][0]["count"] == 0
    # custom window: label is the span, bucket period follows the span
    rep2 = generate("SK", "daily", now_epoch=30 * 86400, start_epoch=0)
    assert rep2["period"] == "monthly" and "→" in rep2["label"], rep2["label"]
    try:
        generate("SK", "daily", now_epoch=10, start_epoch=20)
        raise AssertionError("start_after_end not raised")
    except ValueError as e:
        assert str(e) == "start_after_end"
    doc = _archive_doc("daily", "1970-01-01", rep, "complete", 0)
    assert doc["health"]["store_write"] == "ok" and doc["security_triage"]["total_clusters"] == 1, doc
    en = render_archived(doc, "en")
    assert en["lang"] == "en" and "Security operations report: last 24 hours" in en["markdown"], en["markdown"]
    assert render_archived(doc, "zh") is doc  # same language: stored markdown as-is
    legacy = {k: v for k, v in doc.items() if k not in ("activity", "lang")}
    assert render_archived(legacy, "en")["markdown"] == rep["markdown"]  # old archive: unchanged
    assert "last 7 days" in generate("SK", "weekly", lang="en")["markdown"]
    assert norm_lang("EN") == "en" and norm_lang("fr") == "zh" and norm_lang(None) == "zh"

    print("copilot_reports self-check OK")


if __name__ == "__main__":
    demo()
