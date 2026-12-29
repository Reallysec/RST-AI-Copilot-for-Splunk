# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""What an investigation knows besides the alert itself, gathered without the LLM:

* ``nearby_events``  the logs of the alert's own entity, 30 minutes either side
* ``past_cases``     earlier investigations of the same entity (archive, 30 days)
* ``kb_hits``        the customer's runbooks for this kind of alert

All three run in both editions: the open edition's single model call has no
tools, so without them it judged the alert alone. The search runs with the
analyst's own session key (their index permissions apply) inside
``[limits] agentic_index_whitelist``. Everything returned is RAW: the handler
masks it before it goes into a prompt. Every function is best-effort and returns
an empty result on failure; ``[investigate] auto_context = 0`` turns them off.
"""
from __future__ import annotations

import json
import logging
import re
import time
from datetime import timedelta

import copilot_enrich
import copilot_time_anchor
from copilot_toolguard import parse_indexes

logger = logging.getLogger(__name__)

WINDOW = timedelta(minutes=30)
SEARCH_SECONDS = 15
MAX_SCANNED = 200000  # newest matching events the search looks at
MAX_EVENTS = 30
PER_PATTERN = 3      # samples per kind of event (sourcetype + punct + outcome + event code / status / action)
MAX_TERMS = 4
MAX_CELL = 600
MAX_CHARS = 16000
MAX_CASES = 3
CASE_SCAN = 200

# The acting side first: a busy server's address (dest / host) matches every
# client it has, so those are only used when nothing else names an entity.
_ACTOR = (("ip", ("src_ip", "src", "source.ip", "clientip", "c_ip", "remote_ip")),
          ("user", ("user", "user.name", "src_user", "account", "Account_Name")),
          ("host", ("src_host", "src_nt_host")))
_TARGET = (("host", ("dest", "dest_host", "dvc", "host.name", "host")),
           ("ip", ("dest_ip", "destination.ip", "host.ip")))
_GENERIC = frozenset(("unknown", "none", "null", "n/a", "na", "-", "localhost", "127.0.0.1", "0.0.0.0", "::1",
                      "::", "true", "false", "various", "multiple"))
_COMMON_USERS = frozenset(("root", "admin", "administrator", "system", "guest", "test", "user", "nobody",
                           "anonymous", "local", "network", "service"))
# No quote, backslash or wildcard can reach the SPL.
_SAFE_TERM = re.compile(r"[A-Za-z0-9._@:$-]{2,128}")
_FIELDS = ("_time index sourcetype host source user src_user src src_ip dest dest_ip action status signature "
           "process_name similar_events _raw")
# "Failed password for x" and "Accepted password for x" have the same punct: the
# one login that worked must not hide among the hundreds that did not.
_OUTCOME = ('case(match(_raw, "(?i)fail|den(y|ied)|block|reject|refus|invalid|error|drop"), "no", '
            'match(_raw, "(?i)accept|success|allow|grant|permit"), "yes", true(), "-")')
# Nor behind a number: punct drops letters and digits, so Windows 4624 / 4625 and
# HTTP 200 / 403 look alike without the field that tells them apart.
_KIND = " . ".join(['sourcetype', '"|"', 'coalesce(punct, "")', '"|"', _OUTCOME] + [
    p for f in ("EventCode", "status", "action") for p in ('"|"', f'coalesce(mvjoin({f}, ","), "")')])
_TITLE_KEYS = ("rule_name", "search_name", "rule_title", "signature", "alert_type", "title", "name")


def enabled() -> bool:
    from copilot_config import fresh_conf_stanza
    try:
        return str(fresh_conf_stanza("investigate").get("auto_context", "1")).strip().lower() not in (
            "0", "false", "no", "off")
    except Exception:  # noqa: BLE001 — no stanza = the shipped default
        return True


def _values(doc, groups):
    out = []
    for kind, fields in groups:
        for f in fields:
            raw = copilot_enrich._dig(doc, f)
            for v in (raw if isinstance(raw, list) else [raw]):
                v = copilot_enrich.normalize_user(v) if kind == "user" else str(v or "").strip().lower()
                if v and v not in _GENERIC and _SAFE_TERM.fullmatch(v) and (kind, v) not in out:
                    out.append((kind, v))
    return out


def entities(doc) -> list:
    """The values to look the alert up by, at most MAX_TERMS."""
    if not isinstance(doc, dict):
        return []
    found = _values(doc, _ACTOR)
    # "root" alone says little next to an address, and matches half the logs.
    named = [v for k, v in found if not (k == "user" and v in _COMMON_USERS)]
    values = named or [v for _k, v in _values(doc, _TARGET)] or [v for _k, v in found]
    return list(dict.fromkeys(values))[:MAX_TERMS]


class Nearby(list):
    """The sampled rows, plus what the model has to know about the search."""
    partial = False       # stopped at MAX_SCANNED or SEARCH_SECONDS: older events may be missing
    zone_unknown = False  # the alert time names no zone: the window was widened


def nearby_spl(values, anchor, whitelist) -> str:
    scope = " OR ".join(f'index="{i}"' for i in sorted(whitelist)) if whitelist else "index=*"
    terms = " OR ".join(f'"{v}"' for v in values)
    half = WINDOW + copilot_time_anchor._slack(anchor)
    earliest = copilot_time_anchor.bound(anchor - half)
    latest = copilot_time_anchor.bound(anchor + half)
    return (f'search ({scope}) earliest="{earliest}" latest="{latest}" ({terms}) | head {MAX_SCANNED} '
            f"| eventstats count AS scanned | eval _kind={_KIND} "
            "| eventstats count AS similar_events BY _kind | streamstats count AS _nth BY _kind "
            f"| where _nth<={PER_PATTERN} | sort {MAX_EVENTS} _nth, similar_events | table {_FIELDS} scanned")


def nearby_events(session_key, doc, search=None):
    """Sample events of the alert's entity around its own time, oldest first, or
    None when no search was possible (no entity, no alert time, search failed);
    empty means the search ran to its end and found nothing."""
    values = entities(doc)
    anchor = copilot_time_anchor.find_anchor(json.dumps(doc, default=str)) if values else None
    if not anchor:
        return None
    from copilot_config import INDEX_WHITELIST_UNREADABLE, load_index_whitelist
    allowed = load_index_whitelist()
    if allowed == INDEX_WHITELIST_UNREADABLE:
        return None
    whitelist = {i for i in parse_indexes(allowed) if _SAFE_TERM.fullmatch(i)}
    if allowed.strip() and not whitelist:
        return None
    if search is None:
        from copilot_schema import oneshot

        def search(spl):
            return oneshot(session_key, spl, timeout=SEARCH_SECONDS + 5, max_time=SEARCH_SECONDS)
    t0 = time.monotonic()
    try:
        rows = search(nearby_spl(values, anchor, whitelist))
    except Exception as e:  # noqa: BLE001 — type only: the text could quote a real value
        logger.warning("nearby events search failed (%s)", type(e).__name__)
        return None
    # At max_time Splunk returns what it has so far, with no error.
    partial = time.monotonic() - t0 >= SEARCH_SECONDS or any(
        str(r.get("scanned")) == str(MAX_SCANNED) for r in rows if isinstance(r, dict))
    own = str(doc.get("_raw") or "").strip()
    rows = [{k: v for k, v in r.items() if v not in (None, "", []) and k != "scanned"}
            for r in rows if isinstance(r, dict)]
    rows = [r for r in rows if not own or str(r.get("_raw") or "").strip() != own]
    if partial and not rows:
        return None  # not "nothing else there": the search did not get to the end
    out = Nearby(sorted(rows, key=lambda r: str(r.get("_time") or "")))
    out.partial, out.zone_unknown = partial, anchor.tzinfo is None
    return out


def clip_rows(rows) -> list:
    """Bound what goes into the prompt. Runs AFTER masking: a value cut in half
    would no longer look like what the masking rules search for."""
    out, size = [], 2
    for r in rows:
        r = {k: (v[:MAX_CELL] + "…" if isinstance(v, str) and len(v) > MAX_CELL else v) for k, v in r.items()}
        size += len(json.dumps(r, ensure_ascii=False)) + 2
        if size > MAX_CHARS:
            break
        out.append(r)
    return out


def past_cases(kv, doc, alert_text=None) -> list:
    """[{id, created_at, payload}] of the newest investigations of the same
    entity, one per chain of follow-ups. A run on this very alert is left out:
    its answer would only repeat itself."""
    values = set(entities(doc))
    if not values:
        return []
    import copilot_analysis
    cutoff = time.time() - copilot_analysis._ttl_seconds()
    try:
        rows = kv.query(copilot_analysis.COLL, query={"kind": "investigation", "created_at": {"$gte": cutoff}},
                        sort="-created_at", limit=CASE_SCAN)
    except Exception as e:  # noqa: BLE001
        logger.warning("past investigations unreadable (%s)", type(e).__name__)
        return []
    # parent_id names the conclusion a follow-up continued, itself perhaps a follow-up.
    parents = {r.get("id"): r.get("parent_id") for r in rows}

    def root_of(i):
        walked = set()
        while parents.get(i) and i not in walked:
            walked.add(i)
            i = parents[i]
        return i
    out, seen = [], set()
    for r in rows:
        root = root_of(r.get("id"))
        if root in seen or (alert_text and r.get("source_alert") == alert_text):
            continue
        try:
            payload = json.loads(r.get("payload") or "{}")
        except (TypeError, ValueError):
            continue
        assets = payload.get("affected_assets") if isinstance(payload, dict) else None
        ids = {copilot_enrich.normalize_user(a.get("id")) if a.get("type") in ("user", "account")
               else str(a.get("id") or "").strip().lower()
               for a in assets if isinstance(a, dict)} if isinstance(assets, list) else set()
        if not ids & values:
            continue
        seen.add(root)
        out.append({"id": r.get("id"), "created_at": r.get("created_at"), "payload": payload})
        if len(out) >= MAX_CASES:
            break
    return out


def kb_hits(session_key, doc, question="", user=None) -> list:
    """Runbook passages for this kind of alert (by rule name / signature, never
    by the entity: those are looked up above)."""
    names = [str(doc[k]) for k in _TITLE_KEYS if isinstance(doc, dict) and isinstance(doc.get(k), str) and doc[k]]
    query = " ".join(dict.fromkeys([*names, question]))[:500].strip()
    if not query:
        return []
    try:
        import copilot_kb
        return copilot_kb.retrieve(session_key, query, k=3, user=user)
    except Exception as e:  # noqa: BLE001
        logger.warning("knowledge base lookup failed (%s)", type(e).__name__)
        return []
