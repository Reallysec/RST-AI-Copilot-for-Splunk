# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""SPL performance advisor — pure logic (no Splunk imports).

Two halves, both read-only over data the caller fetches:

* ``slow_searches(search, days, top)`` — Top-N searches by total run time from
  ``index=_audit``, plus the scheduler skip ratio. ``search(spl) -> rows`` is
  injected (``copilot_schema.oneshot`` in the handler, a stub in tests).
* ``verify_rewrite(search, original, optimized)`` — syntax-check both SPLs and
  compare their result counts over a bounded window, so a suggested rewrite
  ships with evidence instead of a promise.

Why _audit and not the job inspector: _audit already holds one completed row
per search with total_run_time / scan_count / event_count, for every user, for
as long as the index keeps it. The jobs endpoint only knows about jobs still
alive.
"""
from __future__ import annotations

import re

# Our own probes and Splunk's housekeeping must not show up as "your slowest
# searches" — they are not the customer's queries.
EXCLUDE_PATTERNS = (
    "rst_splunk_ai_copilot", "| copilot", "| splexplain", "index=_audit",
    "index=_internal", "| metadata ", "| rest ", "| typeahead", "| dbinspect",
    "| history", "| makeresults", "index=_introspection", "| summarize ", "_accelerate_dm_",
    "| eventcount", "| savedsearch ", "summarize tstats", "dmc_", "| inputlookup dmc_",
)

# ponytail: one aggregation query, everything else folded in Python.
_AUDIT_SPL = (
    'search index=_audit action=search info=completed search=* user!="splunk-system-user" earliest=-{days}d '
    # _audit sometimes logs total_run_time as 2^64-ish garbage for cancelled /
    # zombie jobs; anything over 30 days is not a real run time.
    '| where isnotnull(total_run_time) AND total_run_time < 2592000 '
    '| stats count AS runs sum(total_run_time) AS total_s max(total_run_time) AS max_s '
    'sum(scan_count) AS scan sum(event_count) AS events '
    'dc(user) AS users values(savedsearch_name) AS saved latest(_time) AS last_t '
    'BY search '
    '| sort -total_s | head {top}'
)
_SKIP_SPL = (
    'search index=_internal sourcetype=scheduler earliest=-{days}d '
    '| stats count AS total count(eval(status="skipped")) AS skipped'
)


def _num(v, default=0.0) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def clean_spl(raw: str) -> str:
    """_audit stores the search as `'search index=... '` (quoted, `search` prefix)."""
    s = (raw or "").strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        s = s[1:-1]
    s = re.sub(r"^\s*search\s+", "", s, count=1)
    return s.strip()


def is_excluded(spl: str) -> bool:
    low = spl.lower()
    return (not low) or any(p in low for p in EXCLUDE_PATTERNS)


def _scan_efficiency(scan: float, events: float) -> float | None:
    """events / scanned — 1.0 means every scanned event was returned, 0.01 means
    the search read 100 events to keep one (a late filter or missing index)."""
    if scan <= 0:
        return None
    return round(min(events / scan, 1.0), 4)


def _row(r: dict) -> dict:
    spl = clean_spl(r.get("search", ""))
    scan, events = _num(r.get("scan")), _num(r.get("events"))
    saved = r.get("saved")
    if isinstance(saved, list):
        saved = next((s for s in saved if s), "")
    return {
        "spl": spl,
        "runs": int(_num(r.get("runs"))),
        "total_s": round(_num(r.get("total_s")), 1),
        "max_s": round(_num(r.get("max_s")), 1),
        "scan_count": int(scan),
        "event_count": int(events),
        "scan_efficiency": _scan_efficiency(scan, events),
        "users": int(_num(r.get("users"))),
        "savedsearch": saved or "",
        "last_run": _num(r.get("last_t")) or None,
    }


def slow_searches(search, days: int = 7, top: int = 20) -> dict:
    """Top-N slow searches + skip ratio. Never raises on an empty/failed half —
    a box without a scheduler log still gets its slow-search table."""
    days, top = max(1, int(days)), max(1, min(int(top), 100))
    rows = []
    # Over-fetch: exclusions are applied after the SPL's head, so ask for more
    # than `top` and trim here. 3x covers a box where our own walkthrough
    # searches dominate _audit.
    for r in search(_AUDIT_SPL.format(days=days, top=top * 3)) or []:
        row = _row(r)
        if is_excluded(row["spl"]):
            continue
        rows.append(row)
        if len(rows) >= top:
            break
    skip = {"total": 0, "skipped": 0, "ratio": None}
    try:
        sk = (search(_SKIP_SPL.format(days=days)) or [{}])[0]
        total, skipped = _num(sk.get("total")), _num(sk.get("skipped"))
        skip = {"total": int(total), "skipped": int(skipped),
                "ratio": round(skipped / total, 4) if total > 0 else None}
    except Exception:  # noqa: BLE001 — scheduler log missing is not an error here
        pass
    return {
        "days": days,
        "total_run_s": round(sum(r["total_s"] for r in rows), 1),
        "searches": rows,
        "scheduler": skip,
    }


# ----------------------------------------------------------------------------
# rewrite verification
# ----------------------------------------------------------------------------
def _strip_head_zero(spl: str) -> str:
    return spl.strip().rstrip("|").strip()


def verify_rewrite(search, original: str, optimized: str, window: str = "-24h") -> dict:
    """Both SPLs get a `| head 0` syntax pass and a `| stats count` over the same
    bounded window. ``count_equal`` is the evidence the UI shows next to the
    rewrite; None when either side failed.

    ``original`` comes from _audit, so any user may have written it: only a
    read-only search runs again here, under the session of whoever asks."""
    from copilot_toolguard import is_read_only

    def _run(spl, suffix):
        try:
            rows = search(f"search {_strip_head_zero(spl)} {suffix}", window)
            return True, rows, ""
        except Exception as e:  # noqa: BLE001
            return False, [], str(e)[:200]

    out = {"window": window, "original": {}, "optimized": {}, "count_equal": None}
    for key, spl in (("original", original), ("optimized", optimized)):
        cnt = None
        ok, err = is_read_only(spl)
        if ok:
            ok, _rows, err = _run(spl, "| head 0")
        if ok:
            ok2, rows, err2 = _run(spl, "| stats count AS c")
            if ok2:
                cnt = int(_num((rows or [{}])[0].get("c")))
            else:
                ok, err = False, err2
        out[key] = {"syntax_ok": ok, "count": cnt, "error": err}
    a, b = out["original"]["count"], out["optimized"]["count"]
    if a is not None and b is not None:
        out["count_equal"] = a == b
    return out


def demo() -> None:
    audit = [
        {"search": "'search index=* | stats count by host'", "runs": "12", "total_s": "340.2",
         "max_s": "60", "scan": "1000000", "events": "12000", "users": "2", "saved": ["", "nightly"], "last_t": "1"},
        {"search": "search index=_internal | stats count", "runs": "99", "total_s": "9999"},
        {"search": "'| rest /services/server/info'", "runs": "1", "total_s": "1"},
        {"search": "'| summarize tstats=t override=partial'", "runs": "8", "total_s": "28000"},
        {"search": "'search index=main sourcetype=x | head 5'", "runs": "3", "total_s": "1.5", "scan": "5", "events": "5"},
    ]
    skip = [{"total": "200", "skipped": "10"}]
    calls = []

    def fake(spl):
        calls.append(spl)
        return skip if "scheduler" in spl else audit

    r = slow_searches(fake, days=7, top=1)
    assert len(r["searches"]) == 1 and r["searches"][0]["spl"] == "index=* | stats count by host", r
    assert r["searches"][0]["scan_efficiency"] == 0.012 and r["searches"][0]["savedsearch"] == "nightly"
    assert r["scheduler"]["ratio"] == 0.05 and "head 3" in calls[0]
    assert is_excluded("index=_internal | stats count") and not is_excluded("index=main")

    def fake2(spl, window):
        if "bad" in spl:
            raise RuntimeError("Error in 'eval' command")
        return [{"c": "42"}]

    v = verify_rewrite(fake2, "index=a | stats count", "index=a | fields host | stats count")
    assert v["count_equal"] is True and v["optimized"]["syntax_ok"]
    v = verify_rewrite(fake2, "index=a", "index=a | eval bad")
    assert v["count_equal"] is None and v["optimized"]["syntax_ok"] is False
    print("copilot_spl_advisor demo ok")


if __name__ == "__main__":
    demo()
