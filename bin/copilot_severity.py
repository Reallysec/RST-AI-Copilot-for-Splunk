# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Alert severity ordering — ONE definition, shared by every consumer.

The ladder ``info < low < medium < high < critical`` was copy-pasted into four
modules (analysis / channels / feishu / notify) plus a hand-reversed fifth in
report_render. The values happened to agree, but the *unknown-value policy* had
already diverged: copilot_analysis mapped an unrecognized severity to ``info``
(don't inflate the dashboard), copilot_notify mapped it to ``high`` (don't drop
an alert we can't classify). Both are right for their context — what was wrong
is that neither said so, and a reader of one had no way to know the other
existed.

So: the ordering lives here once, and ``unknown=`` is an explicit argument at
every call site. Divergence is now a visible choice instead of an accident.

Pure/stdlib only — ``python copilot_severity.py`` self-checks offline.
"""

from __future__ import annotations

# Ascending: index 0 is least severe. Tuple so a consumer can't mutate the
# shared ladder out from under the others.
SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")

# Descending — for report tables that list critical first. Derived, never
# hand-written, so the two can't drift apart.
SEVERITY_DESC = tuple(reversed(SEVERITY_ORDER))


def is_known(sev) -> bool:
    return str(sev or "").strip().lower() in SEVERITY_ORDER


def normalize(sev, *, unknown: str) -> str:
    """Lowercased severity, or ``unknown`` when it isn't on the ladder.

    ``unknown`` is required (no default) on purpose: the safe answer depends on
    what the caller does next. Displaying a list -> "info". Deciding whether to
    page someone -> "high".
    """
    s = str(sev or "").strip().lower()
    return s if s in SEVERITY_ORDER else unknown


def rank(sev, *, unknown: str) -> int:
    """Position on the ladder (0 = info). Comparable across modules."""
    return SEVERITY_ORDER.index(normalize(sev, unknown=unknown))


def max_severity(sevs, *, unknown: str = "info") -> str:
    """The most severe entry in an iterable, ``info`` when empty."""
    best = "info"
    for s in sevs or ():
        if rank(s, unknown=unknown) > rank(best, unknown=unknown):
            best = normalize(s, unknown=unknown)
    return best


def demo():
    assert SEVERITY_ORDER[0] == "info" and SEVERITY_ORDER[-1] == "critical"
    assert SEVERITY_DESC[0] == "critical" and SEVERITY_DESC[-1] == "info"
    assert len(SEVERITY_DESC) == len(SEVERITY_ORDER)

    assert rank("info", unknown="info") == 0
    assert rank("critical", unknown="info") == 4
    assert rank("HIGH", unknown="info") == 3          # case-insensitive
    assert rank("  high  ", unknown="info") == 3      # tolerates padding

    # the whole point: unknown policy is per-caller, and both are reachable
    assert normalize("severe", unknown="info") == "info"
    assert normalize("severe", unknown="high") == "high"
    assert rank(None, unknown="high") == rank("high", unknown="info")

    assert is_known("Low") and not is_known("severe") and not is_known("")

    assert max_severity(["low", "critical", "medium"]) == "critical"
    assert max_severity([]) == "info"
    assert max_severity(["bogus"], unknown="info") == "info"
    assert max_severity(["bogus"], unknown="high") == "high"
    print("copilot_severity self-check OK")


if __name__ == "__main__":
    demo()
