# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Platform → search performance → apply rewrite: the backup keeps the original
SPL across repeated applies, so Revert always gets the original back (audit #4)."""
from __future__ import annotations

import copilot_platform_handler as H

ORIG = "index=web | search status=500 | stats count by host"
R1 = "index=web status=500 | stats count by host"
R2 = "| tstats count where index=web status=500 by host"


def test_first_apply_backs_up_current():
    b = H.advisor_backup(None, ORIG, R1, "admin")
    assert b["spl"] == ORIG and b["applied"] == R1


def test_second_apply_on_our_rewrite_keeps_original():
    first = H.advisor_backup(None, ORIG, R1, "admin")
    second = H.advisor_backup(first, R1, R2, "admin")
    assert second["spl"] == ORIG and second["applied"] == R2


def test_search_edited_by_hand_since_apply_is_the_new_backup():
    first = H.advisor_backup(None, ORIG, R1, "admin")
    second = H.advisor_backup(first, "index=web status=5* | stats count", R2, "admin")
    assert second["spl"] == "index=web status=5* | stats count"


def test_legacy_backup_without_applied_is_kept():
    legacy = {"spl": ORIG, "by": "admin", "ts": 1.0}
    assert H.advisor_backup(legacy, R1, R2, "admin")["spl"] == ORIG
