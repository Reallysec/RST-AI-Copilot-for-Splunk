# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Router reports who actually answered; audit + usage carry it through."""

import json

import copilot_audit
import types

import ee_loader
import copilot_usage


class _Cap:
    def __init__(self):
        self.lines = []

    def info(self, msg):
        self.lines.append(json.loads(msg))


def test_record_writes_provider_and_served_model(monkeypatch):
    cap, sunk = _Cap(), []
    monkeypatch.setattr(copilot_audit, "_logger", cap)
    monkeypatch.setattr(ee_loader, "load_ee", lambda m: types.SimpleNamespace(fan_out=sunk.append))
    copilot_audit.record("nl2spl", "alice", model="primary-m",
                         usage={"total_tokens": 9, "provider": "rstv_fb", "served_model": "fb-m"})
    ev = cap.lines[0]
    assert ev["total_tokens"] == 9 and ev["model"] == "primary-m"
    assert ev["provider"] == "rstv_fb" and ev["served_model"] == "fb-m"
    assert sunk == [ev]  # same event reaches syslog/webhook sinks


def test_record_agentic_usage_without_tokens(monkeypatch):
    cap = _Cap()
    monkeypatch.setattr(copilot_audit, "_logger", cap)
    monkeypatch.setattr(ee_loader, "load_ee", lambda m: types.SimpleNamespace(fan_out=lambda ev: None))
    copilot_audit.record("explain", "bob", usage={"provider": "primary", "served_model": "m"})
    ev = cap.lines[0]
    assert "total_tokens" not in ev and ev["provider"] == "primary"


def test_usage_groups_by_served_model_fallback_model():
    seen = []
    copilot_usage.token_aggregate(lambda spl, count=0: seen.append(spl) or [], 0, 1)
    by_model = [s for s in seen if "by model" in s]
    assert by_model and "eval model=coalesce(served_model, model) |" in by_model[0] and "by model kind" in by_model[0]
