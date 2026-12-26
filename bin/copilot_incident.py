# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Incident report: render a SOC-shippable Markdown report from an alert + its
investigation result.

Splunk port of the Elastic report.py (singular). The heavy investigation LLM
call already happens in copilot_investigate_handler; this module takes that
structured `investigation` dict (+ the alert) and renders Markdown deterministically,
optionally prefixed by a short LLM-written executive summary.

`render_markdown` is pure (defensive against malformed investigation fields) so
`python copilot_incident.py` self-checks offline. Assembling the Enterprise
incident report (the LLM executive summary + `generate`) lives in
`ee/incident_report.py`; what stays here is shared with open-source features
(the investigation's ticket body and conclusion push, report language).
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

def _md_cell(s) -> str:
    text = "" if s is None else str(s)
    return text.replace("|", "\\|").replace("\n", " ")


def _as_list(v) -> list:
    """A malformed field may be a truthy scalar (e.g. `timeline: 1`); iterating
    that raises. Only real lists pass through; anything else -> []. `x or []`
    is not enough — it lets scalars through."""
    return v if isinstance(v, list) else []


# The report numbers the actions; the model often numbers them too ("1. Verify…"),
# which rendered "1. 1. Verify…". Same rule as frontend lib/ordinal.ts (ASCII
# digits only, so both agree): "4625 failed logons", "10.10.20.57 …", "1.x
# versions", "第3条规则命中…" aren't ordinals and stay.
_LEADING_ORDINAL = re.compile(
    r"^\s*(?:[0-9]{1,2}[.)、．](?![0-9]|x(?![A-Za-z0-9_]))|[（(][0-9]{1,2}[)）]|第[0-9]{1,2}[条步项](?:[、：:]|\s))\s*")


def strip_ordinal(s: str) -> str:
    return _LEADING_ORDINAL.sub("", s, count=1) or s


# alert_type's example values in the investigation prompt are a Chinese taxonomy;
# English runs before 2.0.17 copied them ("暴力破解 - Password Spraying"). For
# English output map those terms, and use the result only when no Chinese is
# left (same rule as frontend lib/analysisFollowUp.ts alertTypeLabel).
_ALERT_TYPE_EN = [(re.compile(p, re.I), en) for p, en in (
    (r"暴力破解", "Brute Force"), (r"SQL\s*注入", "SQL Injection"), (r"横向移动", "Lateral Movement"),
    (r"可疑外联", "Suspicious Outbound Connection"), (r"内网扫描", "Internal Network Scan"),
    (r"Webshell\s*上传", "Webshell Upload"), (r"账号泄[漏露]", "Account Leak"), (r"异常登录", "Anomalous Login"),
    (r"\s*、\s*", ", "))]
_CJK = re.compile(r"[\u3000-\u303f\u3400-\u9fff\uff00-\uffef]")


def alert_type_label(alert_type, lang):
    if lang != "en" or not isinstance(alert_type, str) or not _CJK.search(alert_type):
        return alert_type
    out = alert_type
    for rx, en in _ALERT_TYPE_EN:
        out = rx.sub(en, out)
    return alert_type if _CJK.search(out) else out


# Evidence-check caveats (copilot_evidence_check) for every outbound rendering of
# an investigation — report markdown, tickets, notify cards — in the output
# language ([reports] language). Summary and recommended actions are checked for
# identifiers only (notable / alert / record ids, tickets).
_UNVERIFIED = {"zh": "（未核实）", "en": " (unverified)"}


def unverified_items(inv) -> set:
    """(section, index) of items the evidence check flagged; empty for records
    from before 2.0.17 or a malformed check."""
    check = (inv or {}).get("evidence_check")
    items = check.get("items") if isinstance(check, dict) else None
    return {(i.get("section"), i.get("index")) for i in _as_list(items) if isinstance(i, dict)}


def unverified_mark(lang) -> str:
    return _UNVERIFIED["en" if lang == "en" else "zh"]


def unverified_note(inv, lang) -> str:
    """One line for the top of a rendering, '' when nothing was flagged."""
    n = len(unverified_items(inv))
    if not n:
        return ""
    if lang == "en":
        return f"{n} claim{'' if n == 1 else 's'} not found in the retrieved evidence"
    return f"{n} 项说法未在检索证据中找到"


# Report text per output language. zh is the original wording (byte-identical);
# en mirrors it. The language is the requesting UI's on an on-demand action,
# else [reports] language (output_lang), like the ops reports.
_S = {
    "zh": {
        "title": "安全事件报告 — {t}", "generated": "生成时间", "severity": "严重程度",
        "confidence": "置信度", "fp": "疑似误报", "yes": "是", "no": "否", "colon": "：",
        "paren": "（{x}）", "exec": "执行摘要", "not_generated": "_(未生成)_",
        "conclusion": "调查结论", "not_provided": "_(未提供)_", "timeline": "时间线",
        "chain": "攻击链（MITRE 战术阶段）", "mitre": "MITRE ATT&CK 技术",
        "mitre_head": "| ID | 技术名 | 证据 |", "assets": "受影响资产",
        "actions": "处置建议（按优先级）", "appendix": "附录：原始证据日志",
        "appendix_n": "_共 {n} 条相关日志，按时间倒序。_",
        "footer": "_由 RST AI Copilot for Splunk 自动生成。请人工复核后再作为正式交付物。_",
        "incident": "安全事件", "conclusion_card": "调查结论", "join": "；",
    },
    "en": {
        "title": "Security incident report — {t}", "generated": "Generated at", "severity": "Severity",
        "confidence": "Confidence", "fp": "Likely false positive", "yes": "Yes", "no": "No", "colon": ": ",
        "paren": " ({x})", "exec": "Executive summary", "not_generated": "_(not generated)_",
        "conclusion": "Investigation conclusion", "not_provided": "_(not provided)_", "timeline": "Timeline",
        "chain": "Attack chain (MITRE tactics)", "mitre": "MITRE ATT&CK techniques",
        "mitre_head": "| ID | Technique | Evidence |", "assets": "Affected assets",
        "actions": "Recommended actions (by priority)", "appendix": "Appendix: raw evidence logs",
        "appendix_n": "_{n} related log event{s}, newest first._",
        "footer": "_Generated by RST AI Copilot for Splunk. Review before using it as a formal deliverable._",
        "incident": "Security incident", "conclusion_card": "Investigation conclusion", "join": "; ",
    },
}


def conclusion_card(inv, markdown, lang) -> dict:
    """The notify card for an investigation conclusion. Evidence-check caveats
    in the card's language: the count leads the intent line; a flagged summary,
    entity or action carries the mark."""
    asset = (inv.get("affected_assets") or [{}])[0] if isinstance(inv.get("affected_assets"), list) else {}
    asset = asset if isinstance(asset, dict) else {}
    actions = inv.get("recommended_actions") or []
    actions = actions if isinstance(actions, list) else []
    note = unverified_note(inv, lang)
    flagged = unverified_items(inv)

    def marked(section, i, s):
        return f"{s}{unverified_mark(lang)}" if s and (section, i) in flagged else s
    summary = marked("summary", 0, inv.get("summary") or "")
    return {
        "rule_name": alert_type_label(inv.get("alert_type"), lang) or text("conclusion_card", lang),
        "severity": inv.get("severity") or "info",
        "attack_intent": "\n".join(x for x in (note, summary) if x),
        "entity_field": asset.get("type"),
        "entity": marked("affected_assets", 0, asset.get("id")),
        "recommendation": markdown[:1500] if markdown else text("join", lang).join(
            marked("recommended_actions", i, str(a)) for i, a in enumerate(actions[:3])),
    }


def text(key, lang) -> str:
    return _S["en" if lang == "en" else "zh"][key]


def output_lang(request_lang, session_key) -> str:
    """Outbound language for a rendering of an investigation: the requesting
    UI's language when the action sent one (download / copy / push / ticket /
    notify from the dialog, as on-demand ops reports do), else [reports]
    language (copilot_reports.report_language), as scheduled reports do."""
    rl = str(request_lang or "").strip().lower()
    if rl:
        return "en" if rl.startswith("en") else "zh"
    import copilot_reports
    return copilot_reports.report_language(session_key)


def render_markdown(alert, investigation, *, exec_summary="", evidence=None, generated_at=None, lang="zh"):
    """Deterministic Markdown from a (possibly caller-supplied, un-normalized)
    investigation dict, in ``lang`` (zh | en). Never raises on malformed fields
    — a report must not 500."""
    inv = investigation or {}
    evidence = evidence or []
    T = _S["en" if lang == "en" else "zh"]
    c = T["colon"]
    ts = generated_at or datetime.now(timezone.utc).isoformat()
    sev = inv.get("severity") or "info"
    alert_type = alert_type_label(inv.get("alert_type"), lang) or "Unknown"
    is_fp = bool(inv.get("is_likely_false_positive"))
    flagged = unverified_items(inv)

    def mark(section, i):  # the report states a flagged claim with the same caveat as the dialog
        return unverified_mark(lang) if (section, i) in flagged else ""

    fp_reason = inv.get("false_positive_reason") or ""
    fp_reason = fp_reason and fp_reason + mark("false_positive_reason", 0)
    summary = inv.get("summary") or ""
    summary = summary and summary + mark("summary", 0)

    lines = [
        "# " + T["title"].format(t=alert_type), "",
        f"- **{T['generated']}**{c}{ts}",
        f"- **{T['severity']}**{c}**{str(sev).upper()}**",
        f"- **{T['confidence']}**{c}{inv.get('confidence', 'medium')}",
        f"- **{T['fp']}**{c}{T['yes'] if is_fp else T['no']}"
        f"{T['paren'].format(x=fp_reason) if (is_fp and fp_reason) else ''}",
        "",
    ]
    note = unverified_note(inv, lang)
    if note:
        lines += [f"> {note}", ""]
    lines += [
        f"## {T['exec']}", "",
        exec_summary or summary or T["not_generated"], "",
        f"## {T['conclusion']}", "",
        summary or T["not_provided"], "",
    ]

    timeline = _as_list(inv.get("timeline"))
    if timeline:
        lines += [f"## {T['timeline']}", ""]
        for i, item in enumerate(timeline):
            if isinstance(item, dict):
                lines.append(f"- **{item.get('time', '?')}** — {item.get('event', '')}{mark('timeline', i)}")
            else:
                lines.append(f"- {item}")
        lines.append("")

    chain = _as_list(inv.get("attack_chain"))
    if chain:
        lines += [f"## {T['chain']}", ""]
        for i, item in enumerate(chain):
            if isinstance(item, dict):
                lines.append(f"- **{item.get('phase', '?')}** — {item.get('evidence', '')}{mark('attack_chain', i)}")
            else:
                lines.append(f"- {item}")
        lines.append("")

    techniques = _as_list(inv.get("mitre_techniques"))
    if techniques:
        lines += [f"## {T['mitre']}", "", T["mitre_head"], "|---|---|---|"]
        for i, tech in enumerate(techniques):
            if not isinstance(tech, dict):
                tech = {"name": tech}
            lines.append(f"| {_md_cell(tech.get('id', ''))} | {_md_cell(tech.get('name', ''))} "
                         f"| {_md_cell(tech.get('evidence', ''))}{mark('mitre_techniques', i)} |")
        lines.append("")

    assets = _as_list(inv.get("affected_assets"))
    if assets:
        lines += [f"## {T['assets']}", ""]
        for i, a in enumerate(assets):
            if isinstance(a, dict):
                lines.append(f"- `{a.get('type', '?')}` : `{a.get('id', '')}`{mark('affected_assets', i)}")
            else:
                lines.append(f"- `{a}`")
        lines.append("")

    actions = _as_list(inv.get("recommended_actions"))
    if actions:
        lines += [f"## {T['actions']}", ""]
        for i, act in enumerate(actions, 1):
            lines.append(f"{i}. {strip_ordinal(str(act))}{mark('recommended_actions', i - 1)}")
        lines.append("")

    if evidence:
        lines += [f"## {T['appendix']}", "", T["appendix_n"].format(n=len(evidence), s="" if len(evidence) == 1 else "s"), ""]
        for hit in evidence:
            lines += [f"### `{hit.get('_time') or hit.get('_id') or '?'}`", "", "```json"]
            try:
                lines.append(json.dumps(hit, ensure_ascii=False, indent=2))
            except Exception:
                lines.append(str(hit))
            lines += ["```", ""]

    lines += ["---", T["footer"]]
    return "\n".join(lines)


def demo():
    inv = {
        "alert_type": "暴力破解", "severity": "high", "confidence": "high",
        "summary": "针对 SSH 的暴力破解，源 IP 10.0.0.5 在 5 分钟内 200 次失败登录。",
        "is_likely_false_positive": False,
        "timeline": [{"time": "10:00", "event": "首次失败登录"}, "10:05 触发告警"],
        "attack_chain": [{"phase": "Credential Access", "evidence": "大量失败登录"}],
        "mitre_techniques": [{"id": "T1110", "name": "Brute Force", "evidence": "200 次失败"}],
        "affected_assets": [{"type": "host", "id": "db01"}, "10.0.0.5"],
        "recommended_actions": ["封禁源 IP", "重置受影响账号密码"],
    }
    md = render_markdown({"src_ip": "10.0.0.5"}, inv, exec_summary="管理层无需介入，已自动封禁。")
    for must in ("安全事件报告 — 暴力破解", "HIGH", "执行摘要", "T1110", "封禁源 IP", "首次失败登录", "db01"):
        assert must in md, must

    # defensive: empty / malformed investigation must not raise
    md2 = render_markdown({}, {}, )
    assert "Unknown" in md2 and "_(未提供)_" in md2
    md3 = render_markdown(None, {"timeline": ["raw string item"], "mitre_techniques": ["T1059"]})
    assert "raw string item" in md3 and "T1059" in md3

    # truthy scalar in a list-typed field must not raise (LLM returned `timeline: 1`)
    md5 = render_markdown({}, {"timeline": 1, "attack_chain": "x", "mitre_techniques": 5,
                               "affected_assets": True, "recommended_actions": 3})
    assert "安全事件报告" in md5  # rendered, no TypeError

    # evidence appendix renders JSON blocks
    md4 = render_markdown({}, inv, evidence=[{"_time": "t1", "user": "alice"}])
    assert "原始证据日志" in md4 and "alice" in md4
    print("copilot_incident self-check OK")


if __name__ == "__main__":
    demo()
