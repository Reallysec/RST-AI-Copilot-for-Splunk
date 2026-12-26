# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Per-cluster ack/dismiss: key construction + run annotation."""

import copilot_triage_results as tr


def test_action_key_truncates_to_second():
    # 前端 Math.floor(run.ts) 与后端 int(float(ts)) 对齐 → 同一 key
    assert tr.action_key(1720846800.9, "c3") == "1720846800:c3"
    assert tr.action_key("1720846800", "c1") == "1720846800:c1"


def test_annotate_actions(monkeypatch):
    monkeypatch.setattr(tr, "_action_map",
                        lambda sk: {"1720846800:c1": "ack", "1720846800:c2": "dismiss"})
    runs = [{"ts": 1720846800.5,
             "clusters": [{"cluster_id": "c1"}, {"cluster_id": "c2"}, {"cluster_id": "c3"}]}]
    ann = tr._annotate_actions("SK", runs)
    assert ann[0]["clusters"][0]["action"] == "ack"
    assert ann[0]["clusters"][1]["action"] == "dismiss"
    assert "action" not in ann[0]["clusters"][2]  # 未标记 → 无 action 键


def test_annotate_actions_empty_map(monkeypatch):
    monkeypatch.setattr(tr, "_action_map", lambda sk: {})
    runs = [{"ts": 1.0, "clusters": [{"cluster_id": "c1"}]}]
    assert tr._annotate_actions("SK", runs)[0]["clusters"][0].get("action") is None
