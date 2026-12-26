# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Record search matches the triage title the UI shows (`分诊 N 个聚类`,
`Triage of 1 cluster`), for new rows and for old ones stored as
`N 个 cluster 分诊`."""
from __future__ import annotations

import pytest

import copilot_analysis as a

OLD = {"kind": "triage", "title": "1 个 cluster 分诊", "summary": "x",
       "subject": '{"type": "triage", "value": "1 clusters"}'}
NEW = {"kind": "triage", "title": "分诊 3 个聚类", "summary": "x",
       "subject": '{"type": "triage", "value": "3 clusters"}'}


@pytest.mark.parametrize("needle", ["聚类", "分诊 1 个聚类", "triage of 1 cluster", "triage of 1 clusters"])
def test_old_rows_match_the_displayed_title(needle):
    assert a._matches(OLD, needle.lower())


@pytest.mark.parametrize("needle", ["分诊 3 个聚类", "triage of 3 clusters"])
def test_new_rows_match_the_displayed_title(needle):
    assert a._matches(NEW, needle.lower())


def test_new_title_is_stored_in_chinese_ui_wording():
    assert a._derive("triage", {"clusters": [{"recommendation": "r"}], "total_clusters": 1})["title"] == "分诊 1 个聚类"


def test_long_titles_cut_at_a_word_with_an_ellipsis():
    t = a._derive("explain", {"log_type": "Brute force + scanning attack chain detected across 8 alerts"})["title"]
    assert t == "Brute force + scanning attack chain…"
    assert len(t) <= 40
    t = a._derive("investigation", {"alert_type": "Suspicious PowerShell Download + Credential Access"})["title"]
    assert t == "Suspicious PowerShell Download…"
    zh = a._derive("investigation", {"alert_type": "暴力破解" * 12})["title"]
    assert zh == "暴力破解" * 9 + "暴力破" + "…" and len(zh) == 40
    assert a._derive("investigation", {"alert_type": "Brute Force - Password Spraying"})["title"] == \
        "Brute Force - Password Spraying"
    # exactly 40 is cut too, so the UI can read a stored 40-char title as an old hard cut
    assert a._derive("explain", {"log_type": "x" * 40})["title"].endswith("…")
