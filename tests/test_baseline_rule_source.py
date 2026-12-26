# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""The Rules tab's Source column: bundled CIS rules are "builtin", anything
else is "custom" (every rule used to come back as "kv" and show as built-in)."""
from __future__ import annotations

import json

import copilot_baseline_handler as H


def test_cis_pack_rules_are_builtin_others_custom():
    with open(H._CIS_PACK, encoding="utf-8") as fh:
        first = json.load(fh)[0]["rule_id"]
    assert H._rule_source(first) == "builtin"
    assert H._rule_source("my-own-rule-1") == "custom"
