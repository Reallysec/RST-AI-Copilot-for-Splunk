# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Stand-ins for the license, shared by the core and the Enterprise tests.

The license is decided in bin/ee/licensing.py. In the open-source tree there is
nothing to stub: every Enterprise feature is off.
"""
import importlib.util


def _licensing():
    if importlib.util.find_spec("ee") is None:
        return None
    from ee import licensing
    return licensing


def set_entitled(monkeypatch, fn):
    """``fn(session_key, feature)`` answers for ee.licensing.entitled."""
    ee = _licensing()
    if ee is not None:
        monkeypatch.setattr(ee, "entitled", fn)


def set_license(monkeypatch, payload):
    """The verified payload every handler sees; None = the dev bypass (all on).
    An exception instance is raised instead."""
    def check(handler):
        if isinstance(payload, Exception):
            raise payload
        return payload
    ee = _licensing()
    if ee is not None:
        monkeypatch.setattr(ee, "check_license", check)
