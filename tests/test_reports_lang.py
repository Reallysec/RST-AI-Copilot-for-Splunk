# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Ops report language: zh/en rendering, section numbering, archive re-render
(new archives) vs stored markdown (pre-2.0.11 archives), [reports] language."""

import re

import pytest

import copilot_report_render as render
import copilot_reports as reports


def _ctx(**over):
    ctx = {
        "label": "过去 24 小时", "period": "daily", "generated_at": "g", "start_at": "s", "end_at": "e",
        "license_status": "active",
        "activity": {"total": 2, "by_operation": [{"operation": "investigate", "count": 2}],
                     "timeline": [{"ts": "t", "count": 2}], "severity": render.severity_rows({"high": 2}),
                     "high_ratio": 1.0},
        "triage": {"runs": 0, "total_alerts": 0, "total_clusters": 0, "by_severity": [], "likely_fp": 0,
                   "top_clusters": [], "top_entities": []},
        "baseline": {"run_at": None, "pass_rate": None, "by_verdict": {}, "top_fails": []},
        "exec": {"alerts_total": 1, "high_critical": 1, "entities": 0, "analyzed": 2},
        "alerts": {"total": 0, "timeline": [], "severity": [], "top_rules": [], "top_entities": []},
        "usage": {"total": 2, "success_rate": 1.0, "avg_duration_ms": 10, "unique_users": 1,
                  "by_action": [], "top_users": []},
    }
    ctx.update(over)
    return ctx


def _heads(md):
    return [ln for ln in md.splitlines() if ln.startswith("## ")]


def test_zh_sections_are_numbered_consecutively():
    assert _heads(render.assemble_markdown(_ctx())) == [
        "## 一、高管摘要", "## 二、告警态势", "## 三、AI 分析活动", "## 四、告警分诊态势", "## 五、基线合规",
        "## 附录 · AI 用量与系统健康"]


def test_numbering_has_no_gap_when_alert_section_is_absent():
    ctx = _ctx()
    del ctx["alerts"]
    assert _heads(render.assemble_markdown(ctx))[1] == "## 二、AI 分析活动"


def test_en_report_contains_no_chinese():
    md = render.assemble_markdown(_ctx(label="last 24 hours"), "en")
    assert _heads(md)[:2] == ["## 1. Executive summary", "## 2. Alert posture"]
    assert md.startswith("# Security operations report: last 24 hours")
    assert not re.search(r"[一-鿿：]", md), md


def test_string_tables_have_the_same_keys():
    assert set(render._S["zh"]) == set(render._S["en"])


def test_unknown_lang_renders_zh():
    assert render.assemble_markdown(_ctx(), "fr") == render.assemble_markdown(_ctx())


def _archive(lang="zh"):
    ctx = _ctx(label=reports.period_label("daily", lang))
    summary = {k: ctx[k] for k in ("exec", "alerts", "triage", "baseline", "usage")}
    report = {"generated_at": "g", "start_at": "s", "end_at": "e", "license_status": "active",
              "markdown": render.assemble_markdown(ctx, lang), "summary": summary,
              "activity": ctx["activity"], "lang": lang}
    return reports._archive_doc("daily", "2026-10-06", report, "complete", 0)


def test_new_archive_stores_structured_data_and_rerenders():
    doc = _archive("zh")
    assert doc["lang"] == "zh" and doc["activity"]["total"] == 2
    en = reports.render_archived(doc, "en")
    assert en["lang"] == "en" and en["markdown"].startswith("# Security operations report: last 24 hours")
    back = reports.render_archived(en, "zh")
    assert back["markdown"] == doc["markdown"]


def test_old_archive_without_structured_data_keeps_stored_markdown():
    old = {"_key": "daily-2026-01-01", "period": "daily", "status": "complete",
           "markdown": "# 旧报告", "summary": {"exec": {}}}
    assert reports.render_archived(old, "en") is old


def test_malformed_archive_falls_back_to_stored_markdown():
    doc = _archive("zh")
    doc["activity"] = {"total": 1}  # missing keys -> render raises
    assert reports.render_archived(doc, "en")["markdown"] == doc["markdown"]


@pytest.mark.parametrize("raw,want", [("en", "en"), (" EN ", "en"), ("zh", "zh"), ("fr", "zh"), ("", "zh"),
                                      (None, "zh")])
def test_report_language_conf_is_validated(monkeypatch, raw, want):
    import splunk.entity as entity
    monkeypatch.setattr(entity, "getEntity", lambda *a, **k: {"language": raw})
    assert reports.report_language("SK") == want


def test_tick_uses_conf_language(monkeypatch):
    seen = []
    monkeypatch.setattr(reports, "report_language", lambda sk: "en")
    monkeypatch.setattr(reports, "generate", lambda sk, p, now_epoch=None, lang="zh": (
        seen.append(lang) or {"generated_at": "t", "markdown": "#", "summary": {}, "lang": lang}))

    class KV:
        def __init__(self):
            self.d = {}

        def insert_if_absent(self, coll, key, doc):
            return self.d.setdefault(key, doc) is doc

        def upsert(self, coll, key, doc):
            self.d[key] = doc

    kv = KV()
    assert pytest.importorskip("ee.report_scheduler").generate_due(kv, "SK")
    assert seen and set(seen) == {"en"}
    assert all(d.get("lang") == "en" for d in kv.d.values())
