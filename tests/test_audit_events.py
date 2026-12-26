# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Audit events aggregation (server-side summary + paging) — runs the module's offline self-check."""

import copilot_audit_events as ae


def test_self_check():
    ae.demo()


def test_window_escapes_quotes():
    w = ae.build_window(0, 10, user='a"b')
    assert 'user="a\\"b"' in w


def test_default_window_is_24h():
    calls = []

    def spy(spl, count=0):
        calls.append(spl)
        return []

    ae.events("SK", {}, now_epoch=100000, search=spy)
    assert "earliest=13600 latest=100000" in calls[0]
