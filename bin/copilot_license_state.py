# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""What the core knows about the license.

Activation, heartbeat and verification are in ``bin/ee/``; the functions here
forward to it. The open-source build has no ``ee/``: no license, no license
server, and every Enterprise feature is off. Same contract as the sibling
products' ``license_state`` (Zabbix).
"""
from __future__ import annotations

from copilot_api_errors import ApiError
from ee_loader import load_ee


def check_license(handler) -> dict | None:
    """The verified license payload; raises ApiError without a usable one."""
    ee = load_ee("licensing")
    if ee is None:
        raise ApiError("license_required")
    return ee.check_license(handler)


def require_feature(handler, feature: str) -> dict | None:
    """Raise ``feature_sealed`` unless the license entitles ``feature``."""
    ee = load_ee("licensing")
    if ee is None:
        from copilot_gate import FEATURE_NAMES
        raise ApiError("feature_sealed", feature=FEATURE_NAMES.get(feature, feature), feature_id=feature)
    return ee.require_feature(handler, feature)


def installed_state(handler) -> str:
    """'none' | 'valid' | 'invalid'."""
    ee = load_ee("licensing")
    return "none" if ee is None else ee.installed_state(handler)
