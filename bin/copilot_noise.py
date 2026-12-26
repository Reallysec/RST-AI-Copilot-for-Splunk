# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Alert noise — per-rule disposition stats, FP rate, and measured reduction.

Three places record what analysts decided about an alert; none of them alone
says "this rule is noise". This module folds them into one per-rule view:

* ``index=notable`` — ES status / disposition on each notable (when ES is there,
  or the demo index carries the same fields).
* ``copilot_triage_results`` KV — auto-triage runs; a cluster's ``action``
  (ack / dismiss, from ``triage_action`` audit events) and the model's own
  ``is_likely_fp`` verdict.
* ``copilot_state`` KV — the interactive triage page's dispositions
  (``triage_status``: cluster_id → fp / handled / escalated) joined to the
  clusters in saved batches (``triage_result``).

Everything after the I/O is pure so ``demo()`` / tests can run without Splunk.
``estimate_reduction`` is the honest part of the feature: a suggestion's
"will drop N alerts" comes from running the old and new SPL over the same
window, not from the model.
"""
from __future__ import annotations

import json
import logging
import re
import time

logger = logging.getLogger(__name__)

DEFAULTS = {"fp_rate_threshold": 0.6, "min_alerts": 10, "days": 30, "top_subjects": 5}
FP_STATES = frozenset({"fp", "dismiss", "false_positive", "false positive", "benign"})
TP_STATES = frozenset({"handled", "escalated", "ack", "resolved", "closed", "true_positive", "true positive"})
SUGGESTION_KINDS = ("threshold", "suppress", "exclude")
MAX_SPL_LEN = 6000


def thresholds(conf: dict | None) -> dict:
    out = dict(DEFAULTS)
    for k, default in DEFAULTS.items():
        v = (conf or {}).get(k)
        if v in (None, ""):
            continue
        try:
            out[k] = type(default)(float(v)) if isinstance(default, int) else float(v)
        except (TypeError, ValueError):
            logger.warning("[noise] %s=%r is not a number; using %r", k, v, default)
    return out


def _spl_str(v: str) -> str:
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _dispo(v) -> str:
    v = str(v or "").strip().lower()
    if v in FP_STATES:
        return "fp"
    if v in TP_STATES:
        return "tp"
    return "open"


def notable_spl(index: str, days: int) -> str:
    """One search: per (rule, subject) totals + fp/tp counts + first/last seen.
    ES marks a false positive in ``disposition`` (``disposition:2`` / "False
    Positive"); a closed / resolved ``status`` (5 / 4) without that is a handled
    true positive. Anything else is still open."""
    from copilot_alerts import subject_evals
    return (
        f"search index={_spl_str(index)} earliest=-{int(days)}d "
        "| eval rule_name=coalesce(rule_name, search_name, rule_title, sourcetype)"
        + subject_evals('"-"') +
        '| eval _d=lower(coalesce(disposition, "")), _s=lower(coalesce(status, ""))'
        '| eval dispo=case(match(_d, "false|fp|benign") OR _d=="disposition:2", "fp", '
        '_s=="5" OR _s=="4" OR _s=="closed" OR _s=="resolved", "tp", true(), "open")'
        '| stats count as total, sum(eval(if(dispo=="fp",1,0))) as fp, '
        'sum(eval(if(dispo=="tp",1,0))) as tp, min(_time) as first, max(_time) as last '
        "by rule_name subject_field subject_value"
    )


# ---- pure folds -------------------------------------------------------------

def _rule(acc: dict, name: str) -> dict:
    return acc.setdefault(name, {"rule_name": name, "total": 0, "fp": 0, "tp": 0, "model_fp": 0,
                                 "first_seen": None, "last_seen": None, "subjects": {}})


def _bump(r: dict, n: int, dispo: str, subject: tuple[str, str] | None, first=None, last=None):
    r["total"] += n
    if dispo in ("fp", "tp"):
        r[dispo] += n
    if subject and subject[1] not in ("", "-", None):
        s = r["subjects"].setdefault(subject, {"count": 0, "fp": 0})
        s["count"] += n
        if dispo == "fp":
            s["fp"] += n
    for key, v, pick in (("first_seen", first, min), ("last_seen", last, max)):
        if v is None:
            continue
        r[key] = v if r[key] is None else pick(r[key], v)


def fold_notable(rows: list[dict], acc: dict) -> None:
    for row in rows:
        name = str(row.get("rule_name") or "").strip()
        if not name:
            continue
        r = _rule(acc, name)
        try:
            total, fp, tp = (int(float(row.get(k) or 0)) for k in ("total", "fp", "tp"))
            first = float(row["first"]) if row.get("first") not in (None, "") else None
            last = float(row["last"]) if row.get("last") not in (None, "") else None
        except (TypeError, ValueError):
            continue
        subject = (str(row.get("subject_field") or "-"), str(row.get("subject_value") or "-"))
        _bump(r, total - fp - tp, "open", subject, first, last)
        _bump(r, fp, "fp", subject)
        _bump(r, tp, "tp", subject)


def fold_triage_runs(runs: list[dict], acc: dict, days: int) -> None:
    """Auto-triage runs: ``search_name`` is the rule; a dismissed cluster is FP,
    an acknowledged one TP; the model's ``is_likely_fp`` only feeds ``model_fp``."""
    cutoff = time.time() - days * 86400
    for run in runs:
        name = str(run.get("search_name") or "").strip()
        try:
            ts = float(run.get("ts") or 0)
        except (TypeError, ValueError):
            ts = 0
        if not name or ts < cutoff:
            continue
        r = _rule(acc, name)
        for c in run.get("clusters") or []:
            n = int(c.get("count") or 0)
            subject = (str(c.get("subject_field") or c.get("entity_field") or "-"),
                       str(c.get("subject_value") or c.get("entity") or "-"))
            _bump(r, n, _dispo(c.get("action")), subject, ts, ts)
            if c.get("is_likely_fp"):
                r["model_fp"] += n


def fold_state(batches: list[dict], statuses: dict[str, str], acc: dict) -> None:
    """Interactive triage: saved batches give cluster → rule/subject/count, the
    ``triage_status`` kind gives cluster → disposition. Clusters never marked
    contribute nothing — the page's own volume is the notable index's.
    A batch saved with ``run_key`` (2.0.18+) reads its own run's marks
    (``run:<run_key>:<cluster_id>``); an older batch keeps the bare cluster-id
    key it was saved against, also after it is re-saved (``legacy_keys``) —
    a mark made on its run since then wins."""
    for b in batches:
        value = b.get("value") or {}
        result = value.get("result") or {}
        run_key = str(value.get("run_key") or "")
        legacy = not run_key or bool(value.get("legacy_keys"))
        for c in result.get("clusters") or []:
            cid = str(c.get("cluster_id") or "")
            dispo = _dispo(statuses.get(f"run:{run_key}:{cid}")) if run_key else "open"
            if dispo == "open" and legacy:
                dispo = _dispo(statuses.get(cid))
            if dispo == "open":
                continue
            name = str(c.get("rule_id") or c.get("signature") or "").strip()
            if not name:
                continue
            _bump(_rule(acc, name), int(c.get("count") or 0), dispo,
                  (str(c.get("subject_field") or "-"), str(c.get("subject_value") or "-")))


# Per-run triage marks (2.0.18+): their own kind, so they never crowd the
# unscoped triage_status list (investigation `inv:` marks).
RUN_STATUS_KIND = "triage_run_status"
RUN_STATUS_TTL_DAYS = 30   # = the analysis archive TTL: a run outlives neither
_PRUNE_BATCH = 1000
_PRUNE_SCAN = 50000   # rows looked at per tick, kept ones included


def tick_run_status_ttl(kv, session_key):
    """TICK_JOB entry: drop per-run marks not touched for RUN_STATUS_TTL_DAYS,
    except those of runs someone saved (a saved run keeps its marks). At most
    _PRUNE_BATCH a tick. Returns how many were dropped."""
    cutoff = time.time() - RUN_STATUS_TTL_DAYS * 86400
    keep = _saved_scopes(kv)
    # Kept rows stay old forever: page past them (skip) instead of letting
    # them fill every page, and collect before deleting so paging holds still.
    doomed, skip = [], 0
    while len(doomed) < _PRUNE_BATCH and skip < _PRUNE_SCAN:
        page = kv.query("copilot_state", query={"kind": RUN_STATUS_KIND, "updated_at": {"$lt": cutoff}},
                        sort="_key", limit=_PRUNE_BATCH, skip=skip, fields=["_key", "scope"])
        doomed += [d["_key"] for d in page if d.get("_key") and d.get("scope") not in keep]
        if len(page) < _PRUNE_BATCH:
            break
        skip += _PRUNE_BATCH
    return _prune(kv, doomed[:_PRUNE_BATCH], cutoff)


def _prune(kv, keys: list, cutoff: float) -> int:
    """Delete the collected rows, re-checking each 100 first: a row touched
    since, or whose run was saved meanwhile, stays. A row already gone (404)
    or a failed delete skips just that row."""
    n = 0
    for i in range(0, len(keys), 100):
        chunk = keys[i:i + 100]
        try:
            rows = kv.query("copilot_state", query={"_key": {"$in": chunk}}, limit=len(chunk),
                            fields=["_key", "scope", "updated_at"])
            keep = _saved_scopes(kv)
        except Exception:  # noqa: BLE001
            continue
        for d in rows:
            if float(d.get("updated_at") or 0) >= cutoff or d.get("scope") in keep:
                continue
            try:
                kv.delete("copilot_state", d["_key"])
                n += 1
            except Exception as e:  # noqa: BLE001
                if "404" not in str(e):
                    logger.warning("noise: run-status prune skipped %s: %s", d["_key"], e)
    return n


def _saved_scopes(kv) -> set:
    keep = set()
    for d in kv.query_all("copilot_state", query={"kind": "triage_result"}):
        try:
            v = json.loads(d.get("value") or "null")
        except ValueError:
            continue
        if isinstance(v, dict) and v.get("run_key"):
            keep.add(f"run:{v['run_key']}")
    return keep


def finish(acc: dict, th: dict) -> list[dict]:
    """Rank: rules over the FP threshold with enough volume first, then by volume."""
    top_n = int(th.get("top_subjects") or 5)
    out = []
    for r in acc.values():
        judged = r["fp"] + r["tp"]
        fp_rate = round(r["fp"] / judged, 3) if judged else 0.0
        subjects = sorted(
            ({"field": f, "value": v, "count": s["count"], "fp": s["fp"],
              "fp_share": round(s["fp"] / s["count"], 3) if s["count"] else 0.0}
             for (f, v), s in r["subjects"].items()),
            key=lambda s: (-s["count"], s["value"]))[:top_n]
        noisy = fp_rate >= float(th["fp_rate_threshold"]) and r["total"] >= int(th["min_alerts"])
        out.append({
            "rule_name": r["rule_name"], "total": r["total"], "fp": r["fp"], "tp": r["tp"],
            "open": max(0, r["total"] - judged), "judged": judged, "fp_rate": fp_rate,
            "model_fp": r["model_fp"], "noisy": noisy, "top_subjects": subjects,
            "first_seen": _iso(r["first_seen"]), "last_seen": _iso(r["last_seen"]),
        })
    out.sort(key=lambda x: (not x["noisy"], -x["fp_rate"] if x["noisy"] else 0, -x["total"], x["rule_name"]))
    return out


def _iso(ts) -> str | None:
    if ts is None:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(ts)))


# ---- I/O ------------------------------------------------------------------

def stats(session_key: str, conf: dict | None, index: str) -> dict:
    """Fold all three sources. A source that fails is skipped and named in
    ``sources`` so the page can say "KV unreadable" instead of showing zeros."""
    from copilot_kvstore import KVStore
    from copilot_schema import oneshot
    import copilot_seats
    import copilot_triage_results

    th = thresholds(conf)
    days = int(th["days"])
    acc: dict = {}
    sources = {}
    try:
        fold_notable(oneshot(session_key, notable_spl(index, days)), acc)
        sources["notable"] = "ok"
    except Exception as e:  # noqa: BLE001
        logger.warning("noise: notable search failed: %s", e)
        sources["notable"] = "error"
    try:
        fold_triage_runs(copilot_triage_results.list_runs(session_key, limit=500), acc, days)
        sources["triage_runs"] = "ok"
    except Exception as e:  # noqa: BLE001
        logger.warning("noise: triage runs unreadable: %s", e)
        sources["triage_runs"] = "error"
    try:
        kv = KVStore(session_key)
        # Any copilot user can write these rows (copilot_state is personal data),
        # but triage decisions need copilot_write: count only those users' rows,
        # each user's marks against their own saved batches.
        writers = copilot_seats.names_with_capability(session_key, "copilot_write")
        by_user: dict = {}
        for d in kv.query_all("copilot_state", query={"kind": {"$in": ["triage_result", "triage_status", RUN_STATUS_KIND]}}):
            try:
                value = json.loads(d.get("value") or "null")
            except ValueError:
                continue
            user = str(d.get("user") or "").lower()
            # No writer at all = Splunk Free (no users, everyone is admin).
            if writers and user not in writers:
                continue
            batches, statuses = by_user.setdefault(user, ([], {}))
            if d.get("kind") == "triage_result":
                if isinstance(value, dict):
                    batches.append({"value": value})
            elif isinstance(value, str):
                statuses[str(d.get("key") or "")] = value
        for batches, statuses in by_user.values():
            fold_state(batches, statuses, acc)
        sources["triage_state"] = "ok"
    except Exception as e:  # noqa: BLE001
        logger.warning("noise: copilot_state unreadable: %s", e)
        sources["triage_state"] = "error"
    return {"days": days, "index": index, "thresholds": th, "sources": sources, "rules": finish(acc, th)}


def count_spl(spl: str, days: int) -> str:
    """Wrap a rule's search so it returns one row: how many alerts it would raise
    over the window. Generating pipes (``| tstats``, ``| savedsearch``) already
    start with a pipe; plain searches get ``search`` prepended."""
    body = spl.strip()
    if not body.startswith("|"):
        body = "search " + body
    return f"{body} | stats count as n"


def estimate_reduction(session_key: str, old_spl: str, new_spl: str, days: int) -> dict:
    """Run both searches over the same window; the difference is the real
    reduction. ``ok=False`` with a reason when the new SPL fails (syntax, not
    read-only) — the suggestion stays on the page, flagged unverified."""
    from copilot_preview import is_read_only
    from copilot_schema import oneshot

    ok, reason = is_read_only(new_spl)
    if ok:
        ok, reason = is_read_only(old_spl, allow_macros=True)
    if not ok:
        return {"ok": False, "reason": reason, "before": None, "after": None, "reduction": None}

    def _n(spl):
        rows = oneshot(session_key, count_spl(spl, days), count=1,
                       earliest=f"-{int(days)}d", latest="now")
        return int(float((rows[0] if rows else {}).get("n") or 0))

    try:
        before, after = _n(old_spl), _n(new_spl)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "reason": str(e)[:200], "before": None, "after": None, "reduction": None}
    return {"ok": True, "reason": "", "before": before, "after": after, "reduction": max(0, before - after)}


FIELD_NAME = re.compile(r"[A-Za-z_][\w.:{}@-]{0,99}")
PERIOD = re.compile(r"\d{1,6}[a-z]{0,7}", re.I)  # 1h, 30m, 86400s


def suppress_estimate(session_key: str, spl: str, fields: list[str], period: str, days: int) -> dict:
    """``alert.suppress`` does not change the search; it collapses repeat
    firings per (fields) inside ``period``. Approximate the post-suppression
    count as the number of distinct (period bucket × fields) groups."""
    from copilot_schema import oneshot
    from copilot_toolguard import is_read_only
    span = period.strip() or "1h"
    # The model wrote these two; they go into the SPL below as they are.
    bad = [f for f in fields if f and not FIELD_NAME.fullmatch(f)] or [span] * (not PERIOD.fullmatch(span))
    ok, reason = (False, f"invalid suppression field or period: {bad[0][:80]}") if bad else \
        is_read_only(spl, allow_macros=True)
    if not ok:
        return {"ok": False, "reason": reason, "before": None, "after": None, "reduction": None}
    if is_aggregated(spl):
        # After `| stats …` there is no _time / per-event row to bucket; the
        # suppression collapses whole scheduled firings, which this window
        # search cannot see. Say so rather than print a made-up number.
        return {"ok": False, "reason": "aggregated search: suppression collapses repeat firings per run, "
                                       "not measurable from a window count", "before": None, "after": None,
                "reduction": None}
    body = spl.strip()
    if not body.startswith("|"):
        body = "search " + body
    by = " ".join(f for f in fields if f) or "_time"
    try:
        rows = oneshot(session_key, f"{body} | bin _time span={span} | stats count by _time {by} | stats count as n",
                       count=1, earliest=f"-{int(days)}d", latest="now")
        after = int(float((rows[0] if rows else {}).get("n") or 0))
        rows = oneshot(session_key, count_spl(spl, days), count=1, earliest=f"-{int(days)}d", latest="now")
        before = int(float((rows[0] if rows else {}).get("n") or 0))
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "reason": str(e)[:200], "before": None, "after": None, "reduction": None}
    return {"ok": True, "reason": "", "before": before, "after": after, "reduction": max(0, before - after)}


def coerce_suggestions(raw, rule_spl: str) -> list[dict]:
    """Normalise the model's list: known kinds only, exclusions must name a
    subject, suppression must name fields. Never trust its ``est_reduction``."""
    out = []
    for s in (raw or []) if isinstance(raw, list) else []:
        if not isinstance(s, dict):
            continue
        kind = str(s.get("kind") or "").strip().lower()
        if kind not in SUGGESTION_KINDS:
            continue
        item = {"kind": kind, "rationale": str(s.get("rationale") or "")[:600],
                "risk": str(s.get("risk") or "")[:400]}
        if kind == "suppress":
            fields = [f for f in (str(f).strip() for f in (s.get("fields") or [])) if FIELD_NAME.fullmatch(f)]
            period = str(s.get("period") or "1h").strip()
            if not fields or not PERIOD.fullmatch(period):
                continue
            item["fields"] = fields[:4]
            item["period"] = period
        else:
            spl = str(s.get("spl") or "").strip()
            if not spl or spl == rule_spl.strip() or len(spl) > MAX_SPL_LEN:
                continue
            item["spl"] = spl
        out.append(item)
    return out[:6]


_AGG = re.compile(r"\|\s*(stats|tstats|timechart|chart|top|rare|eventcount|transaction)\b", re.I)


def is_aggregated(spl: str) -> bool:
    return bool(_AGG.search(spl or ""))


def suppress_params(fields: list[str], period: str) -> dict:
    return {"alert.suppress": "1", "alert.suppress.fields": ",".join(fields), "alert.suppress.period": period}


SAVED_SEARCH_FIELDS = ("search", "alert.suppress", "alert.suppress.fields", "alert.suppress.period")


def find_saved_search(session_key: str, name: str) -> dict | None:
    """Look the rule up across every app the caller can see (ES correlation
    searches live in the ES app, not ours). Returns ``{"edit": <entity path>,
    "app": …, <SAVED_SEARCH_FIELDS…>}`` or None."""
    import urllib.parse

    import splunk.rest as rest
    try:
        _r, content = rest.simpleRequest(
            f"/servicesNS/-/-/saved/searches/{urllib.parse.quote(name, safe='')}?output_mode=json",
            sessionKey=session_key, method="GET", raiseAllErrors=True)
    except Exception as e:  # noqa: BLE001
        if "404" in str(e) or "not found" in str(e).lower():
            return None
        raise
    entry = (json.loads(content).get("entry") or [{}])[0]
    if not entry:
        return None
    c = entry.get("content") or {}
    out = {k: str(c.get(k) or "") for k in SAVED_SEARCH_FIELDS}
    out["edit"] = (entry.get("links") or {}).get("edit") or ""
    out["app"] = (entry.get("acl") or {}).get("app") or ""
    return out


def mask_stats(rule_stats: dict, mode: str) -> dict:
    """The LLM's copy of a rule's stats row. Counts pass through; each
    top_subjects value (an IP / user / host the alerts were about) is masked by
    its own subject field, so a ``user`` subject is user-masked even though the
    JSON key it sits under is just ``value``."""
    from copilot_masking import mask_doc, mask_field_samples
    safe = mask_doc(rule_stats, mode)
    if not isinstance(safe, dict):
        return {}  # mask_doc failed closed ("[REDACTED]") — send no stats at all
    subs = rule_stats.get("top_subjects")
    if isinstance(subs, list) and isinstance(safe.get("top_subjects"), list):
        for i, s in enumerate(subs):
            if isinstance(s, dict) and isinstance(safe["top_subjects"][i], dict):
                safe["top_subjects"][i]["value"] = mask_field_samples(
                    str(s.get("field") or ""), [s.get("value")], mode)[0]
    return safe


def unmask_suggestions(suggestions: list[dict], rule_stats: dict, safe_stats: dict) -> list[dict]:
    """The model only saw masked subjects, so its exclusion SPL names them
    masked (``NOT user="a***e"`` — a Splunk wildcard that would hide unrelated
    users' alerts). Put the raw value back where the masked form maps to exactly
    one subject; drop the suggestion when it maps to several (can't tell which)."""
    raw_subs = rule_stats.get("top_subjects") if isinstance(rule_stats, dict) else None
    safe_subs = safe_stats.get("top_subjects") if isinstance(safe_stats, dict) else None
    back: dict[str, set] = {}
    if isinstance(raw_subs, list) and isinstance(safe_subs, list) and len(raw_subs) == len(safe_subs):
        for r, s in zip(raw_subs, safe_subs):
            if isinstance(r, dict) and isinstance(s, dict):
                m, v = s.get("value"), r.get("value")
                if isinstance(m, str) and m and m != v:
                    back.setdefault(m, set()).add(str(v))
    out = []
    for s in suggestions:
        spl = s.get("spl")
        if spl:
            hits = [m for m in sorted(back, key=len, reverse=True) if m in spl]
            if any(len(back[m]) > 1 for m in hits):
                continue
            for m in hits:
                spl = spl.replace(m, next(iter(back[m])))
            s = dict(s, spl=spl)
        out.append(s)
    return out


def suggest(session_key: str, rule_name: str, rule_stats: dict, days: int, user: str | None,
            lang: str | None = None) -> tuple[dict, str, dict | None]:
    """(result, engine, usage). result = {spl, applicable, suggestions[+estimate]}.
    The model proposes; every proposal's "will drop N" is measured here."""
    import copilot_router
    from copilot_config import get_masking_mode, load_llm_config
    from copilot_prompts import NOISE_SYSTEM_PROMPT, build_noise_prompt, resolve_language, with_language

    saved = find_saved_search(session_key, rule_name)
    spl = (saved or {}).get("search") or ""
    cfg = load_llm_config(session_key)
    from copilot_toolguard import SPL_TIME_NOTE
    system = with_language(NOISE_SYSTEM_PROMPT + SPL_TIME_NOTE, resolve_language(cfg.get("response_language"), lang))
    mode = get_masking_mode(session_key)
    safe_stats = mask_stats(rule_stats, mode)
    raw, engine, usage = copilot_router.chat_json(
        session_key, system, build_noise_prompt(rule_name, spl, safe_stats), cfg,
        max_tokens=4096, timeout_seconds=120, mask_mode=mode, user_name=user)
    suggestions = unmask_suggestions(coerce_suggestions(raw.get("suggestions"), spl), rule_stats, safe_stats)
    for s in suggestions:
        if not saved:
            s["estimate"] = {"ok": False, "reason": "rule is not a saved search", "before": None,
                             "after": None, "reduction": None}
        elif s["kind"] == "suppress":
            s["estimate"] = suppress_estimate(session_key, spl, s["fields"], s["period"], days)
        else:
            s["estimate"] = estimate_reduction(session_key, spl, s["spl"], days)
    return {"spl": spl, "applicable": bool(saved), "app": (saved or {}).get("app", ""),
            "suggestions": suggestions}, engine, usage


# ---- self-check -----------------------------------------------------------

def demo() -> None:
    acc: dict = {}
    fold_notable([
        {"rule_name": "SSH brute", "subject_field": "src", "subject_value": "10.0.0.5",
         "total": "50", "fp": "40", "tp": "5", "first": "1700000000", "last": "1700003600"},
        {"rule_name": "SSH brute", "subject_field": "src", "subject_value": "10.0.0.9",
         "total": "10", "fp": "0", "tp": "2", "first": "1700000000", "last": "1700003600"},
        {"rule_name": "Malware", "subject_field": "dest", "subject_value": "pc1",
         "total": "3", "fp": "0", "tp": "3", "first": "1700000000", "last": "1700000000"},
    ], acc)
    fold_triage_runs([{"search_name": "SSH brute", "ts": time.time(),
                       "clusters": [{"count": 20, "action": "dismiss", "entity": "10.0.0.5",
                                     "entity_field": "src", "is_likely_fp": True}]}], acc, 30)
    fold_state([{"value": {"result": {"clusters": [
        {"cluster_id": "c1", "rule_id": "Malware", "count": 2, "subject_field": "dest", "subject_value": "pc1"}]}}}],
        {"c1": "fp"}, acc)
    rules = finish(acc, thresholds({"fp_rate_threshold": "0.6", "min_alerts": "10"}))
    ssh = rules[0]
    assert ssh["rule_name"] == "SSH brute" and ssh["noisy"], rules
    assert ssh["total"] == 80 and ssh["fp"] == 60 and ssh["tp"] == 7 and ssh["model_fp"] == 20, ssh
    assert ssh["top_subjects"][0]["value"] == "10.0.0.5" and ssh["top_subjects"][0]["fp"] == 60, ssh["top_subjects"]
    mal = rules[1]
    assert mal["fp"] == 2 and mal["tp"] == 3 and not mal["noisy"] and mal["fp_rate"] == 0.4, mal
    assert count_spl("index=x | stats count by src", 30).startswith("search index=x")
    assert count_spl("| tstats count where index=x", 30).startswith("| tstats")
    sug = coerce_suggestions([
        {"kind": "threshold", "spl": "index=x | where count>50", "rationale": "r"},
        {"kind": "suppress", "fields": ["src"], "period": "24h"},
        {"kind": "exclude", "spl": "index=x", "est_reduction": 999},  # same as rule → dropped
        {"kind": "delete_all"},
        {"kind": "suppress", "fields": []},
    ], "index=x")
    assert [s["kind"] for s in sug] == ["threshold", "suppress"], sug
    assert "est_reduction" not in sug[0]
    assert suppress_params(["src", "dest"], "24h")["alert.suppress.fields"] == "src,dest"
    assert is_aggregated("index=x | stats count by src") and not is_aggregated("index=x src=1.1.1.1")
    print("copilot_noise demo ok")


if __name__ == "__main__":
    demo()
