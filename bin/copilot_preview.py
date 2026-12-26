# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Read-only SPL preview — run a generated query and return a capped sample so
the analyst can see real results inline and iterate without leaving the page.
Same read-only safety contract as bin/tools.py:run_spl, but usable from the
REST handler context (splunk.rest oneshot, no MCP ToolContext).

The rows are not masked: they come back to the analyst who ran the search,
under their own session, the same rows Splunk Search shows them. Masking is
for LLM egress, and every path that forwards these rows to the model masks
them itself (explain_result, triage, investigate). A lossy mask here also
broke what was built on the rows: j.chen and jason both showed as j***n,
merged into one triage cluster, and drill-downs searched for the mask."""

from copilot_schema import oneshot
from copilot_toolguard import is_read_only  # shared allowlist+denylist guard

PREVIEW_CAP = 5

# is_read_only now lives in copilot_toolguard (pure, offline-self-checked) so the
# preview, the agentic run_spl tool, and detection-rule deploy share one trust
# boundary. Re-exported here for the handler and tests that import it from this
# module.
__all__ = ["is_read_only", "run_preview", "PREVIEW_CAP"]


def run_preview(session_key, spl: str, cap: int = PREVIEW_CAP,
                earliest=None, latest=None) -> dict:
    """Run `spl` read-only and return up to `cap` rows.

    Returns {ok, row_count, capped, rows} on success, or {ok: False, error} on a
    refused/failed search. Best-effort: callers should treat any failure as
    "no preview" and still show the SPL."""
    ok, reason = is_read_only(spl)
    if not ok:
        return {"ok": False, "error": reason}
    query = spl if spl.lstrip().startswith(("|", "search ")) else "search " + spl
    try:
        rows = oneshot(session_key, query, count=cap, earliest=earliest, latest=latest)
    except Exception as e:
        return {"ok": False, "error": str(e)[:400]}

    return {
        "ok": True,
        "row_count": len(rows),
        "capped": len(rows) >= cap,
        "rows": rows[:cap],
    }
