# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""copilot_settings ?section=system (audit forwarding, threat intel, data
allow-list) is admin-only to read, not just to write (audit M: analysts and
viewers could read the syslog / webhook / TI endpoints)."""
from __future__ import annotations

import json

import pytest

import copilot_base
import copilot_settings_handler as H
from copilot_api_errors import ApiError


def _handler(monkeypatch, caps):
    calls = []
    monkeypatch.setattr(H.CopilotSettingsHandler, "_capabilities", lambda self: set(caps), raising=False)
    monkeypatch.setattr(H.CopilotSettingsHandler, "_handle_system",
                        lambda self, conf, js: calls.append(js), raising=False)
    h = H.CopilotSettingsHandler.__new__(H.CopilotSettingsHandler)
    h.getSessionKey = lambda: "sk"
    h.callerArgs = type("A", (), {"data": {"section": ["system"]}})()
    return h, calls


def test_non_admin_cannot_read_system_settings(monkeypatch):
    h, calls = _handler(monkeypatch, {copilot_base.CAP_USE, copilot_base.CAP_WRITE})
    with pytest.raises(ApiError) as ei:
        h.handleList({})
    assert json.loads(str(ei.value))["code"] == "forbidden" and calls == []


def test_admin_reads_system_settings(monkeypatch):
    h, calls = _handler(monkeypatch, {copilot_base.CAP_USE, copilot_base.CAP_ADMIN})
    h.handleList({})
    assert calls == [None]
