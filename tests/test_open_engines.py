# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""The triage, investigation, detection and platform-ops engines are open source.

They used to ship sealed. Since the 2026-12 edition change they are
plain modules in bin/. The sealing machinery is Enterprise code
(tests/ee/test_license_gate.py).
"""
import pytest

import copilot_gate

ENGINES = {
    "alert_triage_core": ("TRIAGE_SYSTEM_PROMPT", "build_triage_prompt"),
    "alert_investigation_core": ("INVESTIGATE_SYSTEM_PROMPT", "build_investigate_prompt",
                                 "FOLLOWUP_SYSTEM_NOTE", "build_followup_prompt"),
    "detection_core": ("DETECTION_SYSTEM_PROMPT", "build_detection_prompt"),
    "platform_ops_core": ("PLATFORM_INTERPRET_SYSTEM_PROMPT", "build_platform_interpret_prompt"),
}


@pytest.mark.parametrize("module,symbols", sorted(ENGINES.items()))
def test_engine_is_a_plain_module(module, symbols):
    mod = __import__(module)
    for symbol in symbols:
        assert hasattr(mod, symbol), f"{module}.{symbol} missing"


@pytest.mark.parametrize("feature", [
    "alert_triage", "alert_investigation", "detection_rule_copilot",
    "platform_ops_copilot", "alert_noise_reduction", "reports",
])
def test_open_edition_features_are_not_paid(feature):
    assert feature not in copilot_gate.FEATURE_NAMES
