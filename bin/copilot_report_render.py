# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Markdown rendering for the security-ops report. Pure functions, no I/O — so
the self-check runs offline (python copilot_report_render.py).

Ported from the Elastic sister app's report_render.py (sparkline + assemble_
markdown [A] 直搬), re-sectioned for the Splunk data sources that exist today:

  一、高管摘要        — audit + triage rollup
  二、告警态势        — alert index (skipped for old ctx without `alerts`)
  三、AI 分析活动      — from index=_internal sourcetype=copilot:audit
  四、告警分诊态势     — from copilot_triage_results KV (real SOC alert clusters)
  五、基线合规        — from baseline KV
  附录 · AI 用量与健康 — from audit

Section numbers are assigned in assemble_markdown over the sections actually
rendered. Every display string lives in _S[lang] (zh | en); severity and
capability codes in the tables are English identifiers either way.

Customer-alert 态势/严重度/top规则 sections are intentionally absent: the Splunk
app has no alert-ingestion store yet (that arrives with M3 alert polling).
"""

from __future__ import annotations

from copilot_severity import SEVERITY_DESC as SEV_ORDER  # critical -> info

_BLOCKS = "▁▂▃▄▅▆▇█"
_INTERVALS = {"daily": "1h", "weekly": "1d", "monthly": "1d"}


def bucket_interval(period: str) -> str:
    return _INTERVALS.get(period, "1d")


def sparkline(counts: list[int]) -> str:
    if not counts:
        return ""
    hi = max(counts)
    if hi <= 0:
        return _BLOCKS[0] * len(counts)
    out = []
    for c in counts:
        idx = int(round((c / hi) * (len(_BLOCKS) - 1)))
        out.append(_BLOCKS[max(0, min(idx, len(_BLOCKS) - 1))])
    return "".join(out)


def severity_rows(by_sev: dict) -> list[dict]:
    """dict{severity: count} -> ordered rows with pct, over the fixed SEV_ORDER."""
    total = sum(by_sev.values())
    rows = []
    for s in SEV_ORDER:
        c = by_sev.get(s, 0)
        rows.append({"severity": s, "count": c,
                     "pct": round(c / total * 100, 1) if total else 0.0})
    return rows


_ZH_NUM = "一二三四五六七八九十"

_S = {
    "zh": {
        "num": lambda n: _ZH_NUM[n - 1] + "、", "colon": "：",
        "title": "# {label}安全运营报告", "generated": "生成时间", "period": "周期",
        "footer": "_由 RST AI Copilot for Splunk 自动生成。请人工复核后再分发。_",
        "exec_h": "高管摘要", "alerts_total": "告警总数", "high_critical": "严重 + 高危告警",
        "entities": "受影响实体", "ai_total": "AI 分析总次数", "ai_high": "研判为严重 / 高危",
        "runs_clusters": "分诊运行 / 聚类", "fp_clusters": "疑似误报聚类",
        "alerts_h": "告警态势", "no_alerts": "_本周期无告警数据。_", "total": "总量", "timeline": "时间序列",
        "sev_table": "| 严重度 | 数量 | 占比 | |",
        "rules_table": "| 规则 | 告警数 | 主要严重度 |",
        "ent_table": "| 实体 | 类型 | 告警数 | 资产/业务名 | 关键度 |",
        "activity_h": "AI 分析活动", "no_activity": "_本周期无 AI 分析记录。_", "calls": "总调用",
        "high_ratio": "高危调查占比", "by_op": "**按能力分布**：", "op_table": "| 能力 | 次数 |",
        "inv_sev": "**调查严重度分布**：",
        "triage_h": "告警分诊态势", "no_triage": "_本周期无分诊记录。_", "runs": "分诊运行",
        "covered": "覆盖告警 / 聚类", "likely_fp": "疑似误报", "cluster_sev": "**聚类严重度分布**：",
        "cluster_sev_table": "| 严重度 | 聚类数 | 占比 | |", "top_clusters": "**Top 高危聚类**：",
        "clusters_table": "| 严重度 | 攻击意图 | 主体 | 数量 | 建议 |",
        "top_subjects": "**Top 受影响主体**：", "subj_table": "| 主体 | 聚类数 |",
        "baseline_h": "基线合规", "no_baseline": "_暂无基线巡检数据。_", "last_scan": "最近巡检",
        "pass_rate": "达标率", "verdicts": "判定分布", "top_fails": "**Top 不合规**：",
        "fails_table": "| 规则 | 主机 | 严重度 |",
        "appendix_h": "## 附录 · AI 用量与系统健康", "ai_calls": "AI 总调用", "success_rate": "成功率",
        "avg_dur": "平均耗时", "users": "活跃用户", "action_table": "| 能力 | 次数 | 成功 | 失败 |",
        "top_users": "**Top 用户**：", "users_table": "| 用户 | 调用 |",
    },
    "en": {
        "num": lambda n: f"{n}. ", "colon": ": ",
        "title": "# Security operations report: {label}", "generated": "Generated at", "period": "Period",
        "footer": "_Generated automatically by RST AI Copilot for Splunk. Review before distributing._",
        "exec_h": "Executive summary", "alerts_total": "Total alerts", "high_critical": "Critical + high alerts",
        "entities": "Affected entities", "ai_total": "AI analyses", "ai_high": "Assessed critical / high",
        "runs_clusters": "Triage runs / clusters", "fp_clusters": "Likely false-positive clusters",
        "alerts_h": "Alert posture", "no_alerts": "_No alert data in this period._", "total": "Total",
        "timeline": "Timeline",
        "sev_table": "| Severity | Count | Share | |",
        "rules_table": "| Rule | Alerts | Main severity |",
        "ent_table": "| Entity | Type | Alerts | Asset / business name | Criticality |",
        "activity_h": "AI analysis activity", "no_activity": "_No AI analysis recorded in this period._",
        "calls": "Total calls", "high_ratio": "High-severity investigation share",
        "by_op": "**By capability**:", "op_table": "| Capability | Count |",
        "inv_sev": "**Investigation severity**:",
        "triage_h": "Alert triage", "no_triage": "_No triage runs in this period._", "runs": "Triage runs",
        "covered": "Alerts / clusters covered", "likely_fp": "Likely false positives",
        "cluster_sev": "**Cluster severity**:",
        "cluster_sev_table": "| Severity | Clusters | Share | |", "top_clusters": "**Top high-risk clusters**:",
        "clusters_table": "| Severity | Attack intent | Entity | Count | Recommendation |",
        "top_subjects": "**Top affected entities**:", "subj_table": "| Entity | Clusters |",
        "baseline_h": "Baseline compliance", "no_baseline": "_No baseline scan data yet._",
        "last_scan": "Last scan", "pass_rate": "Pass rate", "verdicts": "Verdicts",
        "top_fails": "**Top failures**:", "fails_table": "| Rule | Host | Severity |",
        "appendix_h": "## Appendix · AI usage and system health", "ai_calls": "AI calls",
        "success_rate": "Success rate", "avg_dur": "Average duration", "users": "Active users",
        "action_table": "| Capability | Count | Success | Failed |",
        "top_users": "**Top users**:", "users_table": "| User | Calls |",
    },
}
LANGS = tuple(_S)


def _kpi(s: dict, label: str, value) -> str:
    return f"- **{s[label]}**{s['colon']}{value}"


def _bar(pct: float, width: int = 10) -> str:
    filled = int(round(pct / 100 * width))
    return "█" * filled + "·" * (width - filled)


def _esc(v) -> str:
    return str(v).replace("|", "\\|")


def _section_exec(ctx: dict, s: dict) -> list[str]:
    a, tr = ctx["activity"], ctx["triage"]
    high = sum(r["count"] for r in a["severity"] if r["severity"] in ("critical", "high"))
    lines = [s["exec_h"], ""]
    ex = ctx.get("exec")
    if ex:  # tiered summary (the Elastic edition shape): alerts first, AI activity after
        lines += [
            _kpi(s, "alerts_total", f"{ex['alerts_total']:,}"),
            _kpi(s, "high_critical", f"{ex['high_critical']:,}"),
            _kpi(s, "entities", f"{ex['entities']:,}"),
        ]
    lines += [
        _kpi(s, "ai_total", f"{a['total']:,}"),
        _kpi(s, "ai_high", f"{high:,}"),
        _kpi(s, "runs_clusters", f"{tr['runs']} / {tr['total_clusters']:,}"),
        _kpi(s, "fp_clusters", f"{tr['likely_fp']:,}"),
        "",
    ]
    return lines


def _section_alerts(ctx: dict, s: dict) -> list[str]:
    """告警态势 —— Elastic 版的二至五节（态势 / 严重度 / Top 规则 / Top 实体）合成一节。
    ctx 没有 alerts 时（旧归档）整节跳过。"""
    a = ctx.get("alerts")
    if a is None:
        return []
    lines = [s["alerts_h"], ""]
    if not a["total"]:
        return lines + [s["no_alerts"], ""]
    spark = sparkline([b["count"] for b in a["timeline"]])
    lines += [_kpi(s, "total", f"{a['total']:,}"), _kpi(s, "timeline", f"`{spark}`" if spark else "—"), ""]
    lines += [s["sev_table"], "|---|---:|---:|---|"]
    lines += [f"| {r['severity']} | {r['count']:,} | {r['pct']}% | `{_bar(r['pct'])}` |" for r in a["severity"]]
    lines.append("")
    if a["top_rules"]:
        lines += [s["rules_table"], "|---|---:|---|"]
        lines += [f"| {_esc(r['rule_name'])} | {r['count']:,} | {r['severity'] or '—'} |" for r in a["top_rules"]]
        lines.append("")
    if a["top_entities"]:
        lines += [s["ent_table"], "|---|---|---:|---|---|"]
        lines += [f"| `{_esc(e['value'])}` | {e.get('field') or '—'} | {e['count']:,} | "
                  f"{e.get('business_name') or '—'} | {e.get('criticality') or '—'} |" for e in a["top_entities"]]
        lines.append("")
    return lines


def _section_activity(ctx: dict, s: dict) -> list[str]:
    a = ctx["activity"]
    lines = [s["activity_h"], ""]
    if a["total"] == 0:
        return lines + [s["no_activity"], ""]
    spark = sparkline([b["count"] for b in a["timeline"]])
    lines += [
        _kpi(s, "calls", f"{a['total']:,}"),
        _kpi(s, "timeline", f"`{spark}`" if spark else "—"),
        _kpi(s, "high_ratio", f"{a['high_ratio'] * 100:.0f}%"),
        "",
        s["by_op"], "",
        s["op_table"], "|---|---:|",
    ]
    for r in a["by_operation"]:
        lines.append(f"| `{_esc(r['operation'])}` | {r['count']:,} |")
    lines.append("")
    if any(r["count"] for r in a["severity"]):
        lines += [s["inv_sev"], "", s["sev_table"], "|---|---:|---:|---|"]
        for r in a["severity"]:
            lines.append(f"| {r['severity']} | {r['count']:,} | {r['pct']}% | `{_bar(r['pct'])}` |")
        lines.append("")
    return lines


def _section_triage(ctx: dict, s: dict) -> list[str]:
    tr = ctx["triage"]
    lines = [s["triage_h"], ""]
    if tr["runs"] == 0:
        return lines + [s["no_triage"], ""]
    lines += [
        _kpi(s, "runs", f"{tr['runs']}"),
        _kpi(s, "covered", f"{tr['total_alerts']:,} / {tr['total_clusters']:,}"),
        _kpi(s, "likely_fp", f"{tr['likely_fp']:,}"),
        "",
    ]
    if any(r["count"] for r in tr["by_severity"]):
        lines += [s["cluster_sev"], "", s["cluster_sev_table"], "|---|---:|---:|---|"]
        for r in tr["by_severity"]:
            lines.append(f"| {r['severity']} | {r['count']:,} | {r['pct']}% | `{_bar(r['pct'])}` |")
        lines.append("")
    if tr["top_clusters"]:
        lines += [s["top_clusters"], "",
                  s["clusters_table"], "|---|---|---|---:|---|"]
        for c in tr["top_clusters"]:
            subj = _esc(f"{c.get('entity_field') or ''}={c.get('entity') or ''}")[:40]
            rec = _esc(c.get("recommendation") or "—")[:60]
            lines.append(
                f"| {c.get('severity') or '?'} | {c.get('attack_intent') or '?'} | "
                f"`{subj}` | {c.get('count', 0):,} | {rec} |")
        lines.append("")
    if tr["top_entities"]:
        lines += [s["top_subjects"], "", s["subj_table"], "|---|---:|"]
        for e in tr["top_entities"]:
            lines.append(f"| `{_esc(e['value'])}` | {e['count']:,} |")
        lines.append("")
    return lines


def _section_baseline(ctx: dict, s: dict) -> list[str]:
    b = ctx["baseline"]
    lines = [s["baseline_h"], ""]
    if b["run_at"] is None:
        return lines + [s["no_baseline"], ""]
    rate = "—" if b["pass_rate"] is None else f"{b['pass_rate']}%"
    lines += [
        _kpi(s, "last_scan", b["run_at"]),
        _kpi(s, "pass_rate", rate),
        _kpi(s, "verdicts", " / ".join(f"{k}:{v}" for k, v in b["by_verdict"].items()) or "—"),
        "",
    ]
    if b["top_fails"]:
        lines += [s["top_fails"], "", s["fails_table"], "|---|---|---|"]
        for f in b["top_fails"]:
            lines.append(f"| `{_esc(f.get('rule_id') or '—')}` | `{_esc(f.get('host') or '—')}` | {f.get('severity') or '—'} |")
        lines.append("")
    return lines


def _section_appendix(ctx: dict, s: dict) -> list[str]:
    u = ctx["usage"]
    lines = [s["appendix_h"], "",
             _kpi(s, "ai_calls", f"{u.get('total', 0):,}"),
             _kpi(s, "success_rate", f"{u.get('success_rate', 0.0) * 100:.1f}%"),
             _kpi(s, "avg_dur", f"{u['avg_duration_ms']:,} ms" if u.get("avg_duration_ms") is not None else "—"),
             _kpi(s, "users", f"{u.get('unique_users', 0):,}"),
             ""]
    if u.get("by_action"):
        lines += [s["action_table"], "|---|---:|---:|---:|"]
        for r in u["by_action"]:
            lines.append(f"| `{_esc(r['action'])}` | {r['count']:,} | {r['success']:,} | {r['fail']:,} |")
        lines.append("")
    if u.get("top_users"):
        lines += [s["top_users"], "", s["users_table"], "|---|---:|"]
        for r in u["top_users"]:
            lines.append(f"| `{_esc(r['user'])}` | {r['count']:,} |")
        lines.append("")
    return lines


def assemble_markdown(ctx: dict, lang: str = "zh") -> str:
    s = _S.get(lang) or _S["zh"]
    c = s["colon"]
    md = [
        s["title"].format(label=ctx["label"]), "",
        f"- **{s['generated']}**{c}{ctx['generated_at']}",
        f"- **{s['period']}**{c}{ctx['label']} ({ctx['start_at']} → {ctx['end_at']})",
        f"- **License**{c}`{ctx.get('license_status')}`",
        "",
    ]
    n = 0
    for section in (_section_exec, _section_alerts, _section_activity, _section_triage, _section_baseline):
        lines = section(ctx, s)
        if lines:  # number only what is rendered (old ctx has no alerts section)
            n += 1
            lines[0] = f"## {s['num'](n)}{lines[0]}"
        md += lines
    md += _section_appendix(ctx, s)
    md += ["---", s["footer"]]
    return "\n".join(md)


def demo():
    assert sparkline([0, 5, 10]) == "▁▅█", sparkline([0, 5, 10])
    assert sparkline([]) == ""
    assert sparkline([0, 0]) == "▁▁"
    rows = severity_rows({"high": 3, "info": 1})
    assert rows[1] == {"severity": "high", "count": 3, "pct": 75.0}, rows
    assert sum(r["count"] for r in rows) == 4

    ctx = {
        "label": "过去 24 小时", "period": "daily",
        "generated_at": "2026-07-12T00:00:00+00:00",
        "start_at": "2026-07-11T00:00:00+00:00", "end_at": "2026-07-12T00:00:00+00:00",
        "license_status": "active",
        "activity": {
            "total": 12, "by_operation": [{"operation": "investigate", "count": 8}, {"operation": "triage", "count": 4}],
            "timeline": [{"ts": "t1", "count": 2}, {"ts": "t2", "count": 10}],
            "severity": severity_rows({"critical": 1, "high": 2, "medium": 5}),
            "high_ratio": 0.375,
        },
        "triage": {
            "runs": 2, "total_alerts": 140, "total_clusters": 9,
            "by_severity": severity_rows({"high": 3, "medium": 6}),
            "likely_fp": 2,
            "top_clusters": [{"entity_field": "src_ip", "entity": "10.0.0.5", "count": 40,
                              "severity": "high", "attack_intent": "brute_force", "recommendation": "封禁源 IP"}],
            "top_entities": [{"value": "10.0.0.5", "count": 3}],
        },
        "baseline": {"run_at": None, "pass_rate": None, "by_verdict": {}, "top_fails": []},
        "exec": {"alerts_total": 4, "high_critical": 3, "entities": 1, "analyzed": 12},
        "alerts": {"total": 4, "timeline": [{"ts": "t1", "count": 4}], "by_origin": {"poll": 4, "webhook": 0},
                   "severity": severity_rows({"high": 3, "low": 1}),
                   "top_rules": [{"rule_name": "Brute Force | ssh", "count": 3, "severity": "high"}],
                   "top_entities": [{"value": "10.0.0.5", "field": "src", "count": 3,
                                     "business_name": "边界防火墙", "criticality": "high", "owner": None}]},
        "usage": {"total": 12, "success": 11, "fail": 1, "success_rate": 0.9167,
                  "by_action": [{"action": "investigate", "count": 8, "success": 8, "fail": 0}],
                  "top_users": [{"user": "analyst1", "count": 7}],
                  "avg_duration_ms": 1840, "unique_users": 3},
    }
    md = assemble_markdown(ctx)
    for must in ("高管摘要", "告警态势", "Brute Force \\| ssh", "边界防火墙", "AI 分析活动", "告警分诊态势",
                 "brute_force", "暂无基线巡检数据", "成功率"):
        assert must in md, must
    assert "`▂█`" in md  # timeline sparkline rendered
    heads = [ln for ln in md.splitlines() if ln.startswith("## ")]
    assert heads[:5] == ["## 一、高管摘要", "## 二、告警态势", "## 三、AI 分析活动", "## 四、告警分诊态势",
                         "## 五、基线合规"], heads
    en = assemble_markdown({**ctx, "label": "last 24 hours"}, "en")
    assert [ln for ln in en.splitlines() if ln.startswith("## ")][:3] == [
        "## 1. Executive summary", "## 2. Alert posture", "## 3. AI analysis activity"], en
    for must in ("Security operations report: last 24 hours", "Brute Force \\| ssh", "No baseline scan data yet",
                 "Success rate"):
        assert must in en, must
    old = {k: v for k, v in ctx.items() if k not in ("alerts", "exec")}  # pre-alerts ctx: no gap in numbering
    assert "## 二、AI 分析活动" in assemble_markdown(old)
    print("copilot_report_render self-check OK")


if __name__ == "__main__":
    demo()
