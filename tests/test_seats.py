# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Seats are counted from Splunk's user listing and compared to max_users,
never enforced."""
import copilot_seats as seats


def _user(*caps):
    return {"content": {"capabilities": list(caps)}}


def test_counts_only_users_holding_copilot_use():
    doc = {"entry": [_user("copilot_use", "copilot_write"), _user("search"), _user("copilot_use"), {}]}
    assert seats.users_with_capability(doc) == 2


def test_empty_listing_is_zero():
    assert seats.users_with_capability({}) == 0


def test_over_only_when_a_cap_is_exceeded():
    assert seats.over(6, 5) is True
    assert seats.over(5, 5) is False
    assert seats.over(9, -1) is False       # unlimited
    assert seats.over(9, None) is False     # licence without max_users
    assert seats.over(None, 5) is False     # count unavailable
    assert seats.over(6, "5") is True       # payload values may be strings


def test_count_never_raises(monkeypatch):
    import sys
    import types
    fake = types.ModuleType("splunk.rest")

    def boom(*a, **k):
        raise RuntimeError("splunkd down")
    fake.simpleRequest = boom
    monkeypatch.setitem(sys.modules, "splunk.rest", fake)
    assert seats.count("sk") is None
