# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Local MCP tools exposed to the splunklib.ai Agent. The SDK launches this
file as a stdio MCP subprocess; each tool receives an authenticated
``ToolContext`` (ctx.service) for the user who ran the Agent.

All tools are strictly READ-ONLY: run_spl rejects any state-changing or
external command, names are charset-validated before interpolation, and result
sizes are capped. This lets the Agent autonomously probe the real schema and
self-verify generated SPL without being able to mutate anything."""

import json
import os
import re
import sys
import time

# This runs as its own subprocess (python bin/tools.py) — the vendored agentic
# stack lives in bin/lib and must be on sys.path before importing splunklib.ai.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "lib"))

from splunklib.ai.registry import ToolContext, ToolRegistry  # noqa: E402
import splunklib.results as results  # noqa: E402

from copilot_toolguard import (  # noqa: E402  pure, offline-safe
    conf_bool,
    bad_time_bound,
    disallowed_indexes,
    duplicate_time_bound,
    empty_time_window,
    or_branch_time_bound,
    index_allowed,
    is_read_only,
    names_no_index,
    parse_indexes,
    session_key as _bare_session_key,
    splunk_time_modifiers,
    trace_append,
    unscoped_search,
)

try:
    import copilot_masking  # same bin/ dir
except Exception:
    copilot_masking = None

try:
    import copilot_psdecode  # same bin/ dir
except Exception:
    copilot_psdecode = None

try:
    import copilot_time_anchor  # same bin/ dir
except Exception:
    copilot_time_anchor = None

registry = ToolRegistry()

# Effective masking mode is handed to this subprocess via env by copilot_agent,
# so data the Agent pulls itself (run_spl rows / field samples) is redacted
# before reaching the LLM — same governance as user-supplied input.
_MASK_MODE = os.environ.get("RST_COPILOT_TOOL_MASK", "").strip().lower()


def _attach_vault():
    """Cloud/private mode: join the parent request's placeholder vault (encrypted
    hand-off file + in-memory key, both via env) so rows mask to the same
    `10.10.20.x#1` tokens the model already saw, and the model's tokens can be
    restored before a search runs. No hand-off -> None and the old lossy masks
    (never a private numbering, which would clash with the parent's)."""
    # Taken out of the env once read: nothing this process starts needs the key.
    path = os.environ.pop("RST_COPILOT_TOOL_VAULT", "").strip()
    key = os.environ.pop("RST_COPILOT_TOOL_VAULT_KEY", "").strip()
    if not (copilot_masking and _MASK_MODE in ("cloud", "private") and path and key):
        return None
    try:
        v = copilot_masking.Vault.attach(path, key)
    except Exception:
        return None
    copilot_masking.activate(v)
    return v


_VAULT = _attach_vault()

# Optional index whitelist + tool-call trace, both handed in via env by
# copilot_agent. Whitelist empty => unrestricted (back-compat). Trace path empty
# => no tracing.
_INDEX_WHITELIST = parse_indexes(os.environ.get("RST_COPILOT_TOOL_INDEXES", ""))
_TRACE_PATH = os.environ.get("RST_COPILOT_TOOL_TRACE", "").strip()

# Live-progress file (env-passed by the generate handler): every successful tool
# call appends a user-facing phase so the browser can poll real agentic activity.
_PROGRESS_PATH = os.environ.get("RST_COPILOT_PROGRESS_FILE", "").strip()

# The MCP subprocess connects as owner="nobody", so ctx.service can't tell us the
# real analyst — copilot_agent hands their username in via env. session_memory
# scopes strictly to this user (no IDOR: the LLM never supplies a user/thread id).
_TOOL_USER = os.environ.get("RST_COPILOT_TOOL_USER", "").strip()

# Per-turn tool-call cap (env from copilot_agent; 0/blank = unlimited). This
# subprocess lives for exactly one agent turn, so a module counter is the turn
# counter. Past the cap every tool returns the same error so the model stops
# probing and answers with the evidence it already has.
_TOOL_MAX = int(os.environ.get("RST_COPILOT_TOOL_MAX", "0") or 0)
_TOOL_CALLS = 0
_CALL_T0 = 0.0  # start of the current call, for the trace's per-call ms
_BUDGET_MSG = json.dumps({"error": "tool budget exhausted - answer now with the evidence you already have; do not call more tools"})


def _over_budget() -> str:
    """Count this call; return the budget error (truthy) once the cap is hit."""
    global _TOOL_CALLS, _CALL_T0
    _TOOL_CALLS += 1
    _CALL_T0 = time.monotonic()
    if _TOOL_MAX and _TOOL_CALLS > _TOOL_MAX:
        _trace("budget", False, calls=_TOOL_CALLS, max=_TOOL_MAX)
        return _BUDGET_MSG
    return ""


def _trace(tool, ok, **extra):
    # step = call ordinal in this turn (every tool enters via _over_budget, which
    # counts it and starts the clock), ms = that call's wall time.
    extra.setdefault("step", _TOOL_CALLS)
    extra.setdefault("ms", int((time.monotonic() - _CALL_T0) * 1000) if _CALL_T0 else 0)
    trace_append(_TRACE_PATH, tool, ok, **extra)
    if _PROGRESS_PATH:
        try:
            import copilot_progress
            copilot_progress.emit_tool(_PROGRESS_PATH, tool, ok)
        except Exception:
            pass  # progress is decorative — never break a tool call


# What the model got from the non-search tools, kept in the trace as `evidence`
# like run_spl's rows: the evidence check (copilot_evidence_check) backs a claim
# drawn from a field sample, an asset record or a KB page with it. Same rules:
# the already-masked text the model saw, dropped from the UI trace and the
# audit event (copilot_agent), size-capped; the requests fallback still reuses
# run_spl results only (copilot_investigate_handler.evidence_context).
EVIDENCE_TEXT_MAX = 8000


def _seen(tool, out, **extra) -> str:
    """Trace a successful call with the JSON handed to the model; return it."""
    text = json.dumps(out, ensure_ascii=False)
    _trace(tool, True, evidence=text[:EVIDENCE_TEXT_MAX], **extra)
    return text


def _failed(tool, code, e, **extra) -> str:
    """Trace a failed call with a coded ``error`` (the audit event keeps only
    that — copilot_agent strips ``message``) and return the exception text
    masked, for the model and the UI trace: it can echo query / entity values."""
    msg = _mask_text((_VAULT.mask_known(str(e)) if _VAULT else str(e))[:200])
    _trace(tool, False, error=code, message=msg, **extra)
    return msg


def _session_key(ctx):
    """Bare session key for the splunk.rest-based backends (copilot_kb etc.),
    recovered from the connected splunklib Service handed to every tool."""
    return _bare_session_key(getattr(ctx.service, "token", ""))


def _mask_text(s):
    """Redact a free-form string before it reaches the LLM (same governance as
    run_spl rows). Airgapped/unknown mode -> passthrough via mask_text itself."""
    if copilot_masking and _MASK_MODE in ("cloud", "private"):
        try:
            return copilot_masking.mask_text(str(s), _MASK_MODE)
        except Exception:
            return "[REDACTED]"  # fail CLOSED: masking was required, don't leak raw
    return s


def _mask_spl(spl):
    """A saved SPL can hold real values restored from placeholders
    (`user="jchen"`), which content masking can't see: mask it by field name."""
    if copilot_masking and _MASK_MODE in ("cloud", "private"):
        try:
            return copilot_masking.mask_spl(str(spl), _MASK_MODE)
        except Exception:
            return "[REDACTED]"  # fail CLOSED: masking was required, don't leak raw
    return spl


def _mask_rows(spl, rows):
    """Mask result rows by column, following renames in `spl` back to the
    source field (`stats values(user) AS who` masks `who` as a user)."""
    if copilot_masking and _MASK_MODE in ("cloud", "private"):
        try:
            return copilot_masking.mask_spl_rows(spl, rows, _MASK_MODE)
        except Exception:
            return ["[REDACTED]"] * len(rows)  # fail CLOSED: masking was required, don't leak raw
    return rows


def _mask_samples(field, samples):
    """Field-name aware, like the schema context (a `user` sample is masked as
    a user even though no content pattern matches it)."""
    if copilot_masking and _MASK_MODE in ("cloud", "private"):
        try:
            return copilot_masking.mask_field_samples(field, samples, _MASK_MODE)
        except Exception:
            return ["[REDACTED]"]  # fail CLOSED: masking was required, don't leak raw
    return samples

SAFE_NAME = re.compile(r"^[A-Za-z0-9_.:*-]{1,128}$")
SAMPLE_EVENTS = 500
RUN_SPL_CAP = 20
# The model sees every fetched row as long as they fit: long _raw rows shrink to
# the first few, at least RUN_SPL_MIN_ROWS.
RUN_SPL_MIN_ROWS = 5
RUN_SPL_CHARS = 6000


def _rows(ctx, spl, count):
    stream = ctx.service.jobs.oneshot(spl, output_mode="json", count=count)
    out = []
    for r in results.JSONResultsReader(stream):
        if isinstance(r, dict):
            out.append(r)
    return out


@registry.tool()
def list_indexes(ctx: ToolContext) -> str:
    """List the indexes available in this Splunk instance with their event
    counts. Use this to discover which indexes exist before writing SPL."""
    if _b := _over_budget():
        return _b
    spl = "| eventcount summarize=false index=* index=_* | search count>0 | fields index count | sort - count"
    rows = _rows(ctx, spl, 0)
    # Only surface indexes the agent is actually allowed to probe.
    out = [{"index": r.get("index", ""), "count": r.get("count", "")}
           for r in rows if index_allowed(r.get("index", ""), _INDEX_WHITELIST)]
    return _seen("list_indexes", out, count=len(out))


@registry.tool()
def list_sourcetypes(ctx: ToolContext, index: str) -> str:
    """List the sourcetypes in a given index with event counts. Call this after
    picking an index to see what kinds of data it holds."""
    if _b := _over_budget():
        return _b
    if not SAFE_NAME.match(index or ""):
        return json.dumps({"error": "invalid index name"})
    if not index_allowed(index, _INDEX_WHITELIST):
        _trace("list_sourcetypes", False, index=index, error="index_not_whitelisted", refused=True)
        return json.dumps({"error": f"refused: index '{index}' is not in the allowed set"})
    spl = f"| metadata type=sourcetypes index={index} | sort - totalCount | fields sourcetype totalCount"
    rows = _rows(ctx, spl, 0)
    return _seen("list_sourcetypes", [{"sourcetype": r.get("sourcetype", ""), "count": r.get("totalCount", "")} for r in rows],
                 index=index, count=len(rows))


def _sample(value, cap=60):
    """A get_fields sample. Cloud / private: an -enc payload would reach the
    model as raw base64 (masking can't see inside), so it is swapped for a
    placeholder first."""
    if copilot_psdecode and _MASK_MODE in ("cloud", "private"):
        return copilot_psdecode.sample_text(value, cap)
    return value[:cap]


@registry.tool()
def get_fields(ctx: ToolContext, index: str, sourcetype: str) -> str:
    """Return the real field names + sample values for an index/sourcetype
    (last 24h sample). Use this to get the exact field names to put in your SPL
    instead of guessing."""
    if _b := _over_budget():
        return _b
    if not SAFE_NAME.match(index or "") or not SAFE_NAME.match(sourcetype or ""):
        return json.dumps({"error": "invalid index/sourcetype name"})
    if not index_allowed(index, _INDEX_WHITELIST):
        _trace("get_fields", False, index=index, error="index_not_whitelisted", refused=True)
        return json.dumps({"error": f"refused: index '{index}' is not in the allowed set"})
    spl = (f"search index={index} sourcetype={sourcetype} earliest=-24h "
           f"| head {SAMPLE_EVENTS} | fieldsummary maxvals=3 | fields field count values")
    rows = _rows(ctx, spl, 0)
    out = []
    for r in rows:
        samples = []
        raw = r.get("values")
        if raw:
            try:
                parsed = json.loads(raw) if isinstance(raw, str) else raw
                samples = [_sample(str(v.get("value", ""))) for v in parsed[:3] if isinstance(v, dict)]
            except (ValueError, TypeError):
                pass
        out.append({"field": r.get("field", ""), "count": r.get("count", ""), "samples": _mask_samples(r.get("field", ""), samples)})
    return _seen("get_fields", out, index=index, sourcetype=sourcetype, count=len(out))


@registry.tool()
def run_spl(ctx: ToolContext, spl: str) -> str:
    """Run a READ-ONLY SPL search and return its first rows (20 at most). To
    learn how often or who, aggregate first (| stats count by ...), then look at
    single events. Use this
    to VERIFY a query you generated actually parses and returns sensible data;
    if it errors, read the message and fix your SPL. State-changing commands
    are rejected. Time bounds: earliest=/latest= take relative (-24h, -7d@d),
    epoch (1791141789) or %m/%d/%Y:%H:%M:%S (10/11/2026:14:00:00) values."""
    if _b := _over_budget():
        return _b
    # Before the guards, so they judge exactly the SPL that runs.
    spl = splunk_time_modifiers(spl)
    ok, reason = is_read_only(spl)
    if not ok:
        _trace("run_spl", False, error=f"not_read_only:{reason}", refused=True, spl=spl)
        return json.dumps({"error": f"refused: {reason}"})
    if wrong := bad_time_bound(spl):
        _trace("run_spl", False, error="bad_time_bound", refused=True, spl=spl)
        rt = (" Real-time windows (rt...) don't run here; use a relative window such as -5m instead."
              if wrong[1].lower().startswith("rt") else "")
        return json.dumps({"error": f"refused: {wrong[0]}={wrong[1]} is not a time Splunk accepts. Use epoch seconds "
                                    "(1791727200), %m/%d/%Y:%H:%M:%S with a four-digit year (10/01/2026:14:30:00), "
                                    "now, or a relative time (-24h@h); no ISO, no date without its time, no AM/PM "
                                    "or zone suffix, no macro or $token$." + rt})
    # An OR branch first: its message names the actual problem even when the
    # same key also repeats across branches.
    if branch := or_branch_time_bound(spl):
        _trace("run_spl", False, error="or_branch_time_bound", refused=True, spl=spl)
        return json.dumps({"error": f"refused: {branch}= sits inside an OR or NOT group, where Splunk ignores "
                                    "it (one time range per search). Write the range once at the top level, outside "
                                    "any OR/NOT group: (A) OR (B) earliest=-24h; or split it into separate searches, "
                                    "or search one range and filter with | where _time>=..."})
    if dup := duplicate_time_bound(spl):
        _trace("run_spl", False, error="duplicate_time_bound", refused=True, spl=spl)
        return json.dumps({"error": f"refused: {dup}= appears more than once in one search; Splunk keeps only the "
                                    "last one, so the window is wrong. Write each bound once."})
    if empty := empty_time_window(spl):
        _trace("run_spl", False, error="empty_time_window", refused=True, spl=spl)
        # The example is built from this earliest: a fixed date gets copied as is.
        try:
            from datetime import datetime, timedelta
            day = datetime.strptime(empty[0].strip('"'), "%m/%d/%Y:%H:%M:%S")
            hint = f"the next midnight ({(day + timedelta(days=1)).strftime('%m/%d/%Y')}:00:00:00) or "                    f"that day's {day.strftime('%m/%d/%Y')}:23:59:59"
        except ValueError:
            hint = "the next day's 00:00:00 or that day's 23:59:59"
        hint = f" For a single day, set latest to {hint}."
        if any(v.strip('"')[:1] in "-+@" or v.strip('"').lower().startswith("now") for v in empty):
            hint = " Put the older time in earliest and the newer one in latest (earliest=-2h latest=-1h)."
        return json.dumps({"error": f"refused: earliest={empty[0]} latest={empty[1]} is an empty or reversed window "
                                    "(earliest is not before latest), so Splunk would find nothing or reject it." + hint})
    # Confine the agent's own searches to the allowed indexes (empty = any).
    bad = disallowed_indexes(spl, _INDEX_WHITELIST)
    if bad:
        _trace("run_spl", False, error="index_not_whitelisted", indexes=bad, refused=True, spl=spl)
        return json.dumps({"error": f"refused: index(es) {bad} not in the allowed set"})
    # Investigation with a known alert time: a now-relative window searches the
    # wrong hours for any alert that isn't from the last moments (rc6: the prompt
    # note alone didn't stop the model writing earliest=-2h@h).
    if copilot_time_anchor:
        why = copilot_time_anchor.now_relative_refusal(spl, os.environ.get(copilot_time_anchor.ENV, ""))
        if why:
            _trace("run_spl", False, error="now_relative_window", refused=True, spl=spl)
            return json.dumps({"error": why})
    # A whitelist that only blocks NAMED foreign indexes leaves `search foo=bar`
    # (no index= at all) running across every index the analyst can read. Make the
    # agent name one. No-op when no whitelist is configured (the default).
    if unscoped_search(spl, _INDEX_WHITELIST):
        _trace("run_spl", False, error="index_scope_missing", refused=True, spl=spl)
        return json.dumps({"error": "refused: this search must name an index= from the "
                                    f"allowed set ({', '.join(sorted(_INDEX_WHITELIST))}), "
                                    "and a [subsearch] inside it must end in `| fields <names>`"})
    query = spl if spl.lstrip().startswith(("|", "search ")) else "search " + spl
    # `query` stays the model's tokenized SPL (safe to show or send back to an
    # LLM); `run_q` is what executes. Never trace or return run_q.
    run_q = query
    if _VAULT:
        # Restore the real values behind the model's placeholders, then run every
        # guard again on the SPL that will actually execute — a restored value
        # must never smuggle in a command or an index. The refusal stays generic:
        # the reason could quote a real value back to the model.
        try:
            run_q = _VAULT.unmask_spl(query)
        except ValueError:
            run_q = ""
        # A placeholder the vault couldn't pin to one value (mangled and
        # ambiguous) would run as a Splunk wildcard on real data — j***n
        # matches j.chen AND jdoe — and "find" rows by luck. Refuse instead.
        if run_q and (_VAULT.unresolved(run_q) or _VAULT.unminted(query)):
            _trace("run_spl", False, error="unrestored_placeholder", refused=True, spl=query)
            # The example is #0, a number no run hands out: a real-looking one
            # (rc12's `j.***n#1`) can be copied verbatim and name someone.
            return json.dumps({"error": "refused: a placeholder in this search was changed or is not one you were "
                                        "given, so it matches no single value; copy each placeholder exactly as "
                                        "given in the data, including its #number (e.g. user=\"x.***x#0\"); if the "
                                        "value is not a placeholder, rewrite the search without the #number and "
                                        "without masked-style stars (e.g. user=a*b)"})
        # Same order as above; a restored value must not add or break a time bound either.
        if not run_q or not is_read_only(run_q)[0] or bad_time_bound(run_q) or or_branch_time_bound(run_q) \
                or duplicate_time_bound(run_q) \
                or empty_time_window(run_q) \
                or disallowed_indexes(run_q, _INDEX_WHITELIST)                 or unscoped_search(run_q, _INDEX_WHITELIST):
            _trace("run_spl", False, error="refused_after_unmask", refused=True, spl=query)
            return json.dumps({"error": "refused: this search is not allowed once masked values are restored"})
    # `spl` in the trace is the model's own text (written from masked input) and
    # only ever reaches the analyst's UI + their analysis record, never the
    # audit event (copilot_agent strips it). `evidence` is exactly the masked
    # rows handed to the model below: if the agentic turn fails, the requests
    # fallback gets them as context instead of the bare alert. It never reaches
    # the UI trace or the audit (both drop it).
    try:
        rows = _rows(ctx, run_q, RUN_SPL_CAP)
    except Exception as e:
        # Splunk's error text can echo literals from the (executed, unmasked)
        # query; mask it like the rows before it reaches the model, the UI trace
        # or the archived record — known values first, before any truncation.
        msg = _mask_text((_VAULT.mask_known(str(e)) if _VAULT else str(e))[:400])
        _trace("run_spl", False, error="search_failed", message=msg[:200], spl=query)
        return json.dumps({"ok": False, "error": msg}, ensure_ascii=False)
    shown = rows
    if copilot_psdecode:  # decoded -enc payloads ride along, masked like the row
        shown = [copilot_psdecode.enrich_obj(r, _MASK_MODE in ("cloud", "private")) for r in shown]
    safe = _mask_rows(query, shown)
    if _VAULT:
        # Raw text (`_raw`, messages) can still carry a value the field rules
        # didn't see, e.g. the very user the model just searched for. Done on the
        # rows themselves so the fallback evidence below sees the same tokens.
        safe = _VAULT.mask_known_obj(safe)
    # Cut whole rows, after masking (a value cut in half escapes it).
    size = [len(json.dumps(r, ensure_ascii=False)) for r in safe]
    keep = len(safe)
    while keep > RUN_SPL_MIN_ROWS and sum(size[:keep]) > RUN_SPL_CHARS:
        keep -= 1
    safe = safe[:keep]
    _trace("run_spl", True, row_count=len(rows), truncated=len(rows) >= RUN_SPL_CAP, spl=query, evidence=safe)
    out = {"ok": True, "row_count": len(rows), "rows": safe}
    if keep < len(rows) or len(rows) >= RUN_SPL_CAP:
        out["note"] = (f"Showing the first {keep} rows only; there may be more matches. "
                       "Use | stats count by <field> for totals, or narrow the search.")
    # rc11: four index-less searches found nothing before the agent listed indexes.
    if not rows and names_no_index(query):
        out["hint"] = ("No index= was given, so only your default indexes were searched. "
                       "Call list_indexes and add index=<name>.")
    return json.dumps(out, ensure_ascii=False)


# --- agentic knowledge/context tools (KV-backed, read-only, egress-gated) ----
# These reuse the same backends the REST handlers use. They talk KV via
# splunk.rest, which is available under Splunk's python; imported lazily + guarded
# so a subprocess without it degrades to a clean tool error instead of crashing
# the whole registry. Index whitelist is N/A (no event indexes touched); every
# call is still traced, so the agentic_tools audit event covers them.


@registry.tool()
def search_kb(ctx: ToolContext, query: str, k: int = 3) -> str:
    """Search the customer knowledge base for material relevant to `query` and
    return up to `k` excerpts (title + text). Use this to ground SPL/analysis in
    the organization's own runbooks, naming conventions, and prior notes instead
    of guessing. Read-only."""
    if _b := _over_budget():
        return _b
    if not query or not query.strip():
        return json.dumps({"error": "empty query"})
    try:
        k = max(1, min(int(k or 3), 10))
    except (TypeError, ValueError):
        k = 3
    try:
        import copilot_kb
        hits = copilot_kb.retrieve(_session_key(ctx), query.strip(), k=k, user=_TOOL_USER or None)
    except Exception as e:
        msg = _failed("search_kb", "kb_unavailable", e)
        return json.dumps({"error": f"knowledge base unavailable: {msg}"}, ensure_ascii=False)
    # The query stays tokenised: copilot_kb embeds it with an outbound provider
    # (content masking only), and hits retrieved BY a restored value would tell
    # the model which real name a placeholder stands for.
    known = _VAULT.mask_known if _VAULT else str
    out = [{"title": _mask_text(known(h.get("title", ""))),
            "text": _mask_text(known(h.get("text", ""))),
            "score": h.get("score", 0)} for h in hits]
    return _seen("search_kb", out, count=len(out))


@registry.tool()
def lookup_asset(ctx: ToolContext, entity: str, kind: str = "") -> str:
    """Resolve a host / user / IP to its business asset context (criticality,
    owner, department) for prioritization. `kind` is one of host|user|ip
    (inferred when omitted). Returns null context on cloud masking mode by design
    — real asset attributes only leave the instance to a trusted on-prem LLM.
    Read-only."""
    if _b := _over_budget():
        return _b
    if not entity or not entity.strip():
        return json.dumps({"error": "empty entity"})
    try:
        import copilot_enrich
        from copilot_kvstore import KVStore
        raw = copilot_enrich.entity_raw(entity.strip(), (kind or "").strip() or None)
        block = copilot_enrich.asset_context_block(raw, _session_key(ctx), KVStore(_session_key(ctx)), _MASK_MODE)
    except Exception as e:
        msg = _failed("lookup_asset", "asset_unavailable", e)
        return json.dumps({"error": f"asset lookup unavailable: {msg}"}, ensure_ascii=False)
    out = {"asset": block} if block else         {"asset": None, "note": "no asset context (unknown entity or restricted by masking mode)"}
    return _seen("lookup_asset", out, found=bool(block))


@registry.tool()
def session_memory(ctx: ToolContext, limit: int = 6) -> str:
    """Recall the analyst's own recent NL->SPL turns (question + generated SPL),
    newest first, for multi-turn continuity. Scoped to the current user only.
    Read-only."""
    if _b := _over_budget():
        return _b
    if not _TOOL_USER:
        return json.dumps({"error": "no user context available for session memory"})
    try:
        limit = max(1, min(int(limit or 6), 20))
    except (TypeError, ValueError):
        limit = 6
    try:
        import copilot_conversations
        sk = _session_key(ctx)
        threads = copilot_conversations.list_threads(sk, _TOOL_USER, limit=50)
        turns = []
        for t in threads:
            for turn in copilot_conversations.get_thread(sk, t["thread_id"], _TOOL_USER):
                turns.append({"ts": turn.get("ts", 0), "question": turn.get("question", ""),
                              "spl": turn.get("spl", "")})
        turns.sort(key=lambda x: x["ts"], reverse=True)
        turns = turns[:limit]
    except Exception as e:
        msg = _failed("session_memory", "memory_unavailable", e)
        return json.dumps({"error": f"session memory unavailable: {msg}"}, ensure_ascii=False)
    out = [{"question": _mask_text(t["question"]), "spl": _mask_spl(t["spl"])} for t in turns]
    return _seen("session_memory", out, count=len(out))


# --- egress-gated external threat-intelligence tool --------------------------
# The ONLY tool that sends customer data (a raw IP/domain/hash indicator) to a
# third party. It cannot be masked (a masked IP can't be looked up), so it is
# governed by an explicit egress policy in copilot.conf [threat_intel]: OFF by
# default; even when enabled it egresses only on private/airgapped masking mode
# unless allow_cloud_egress is set. Vendor-agnostic (URL template + raw JSON
# response for the LLM to read). Pure guards live in copilot_threatintel.


def _threatintel_conf() -> dict:
    """copilot.conf [threat_intel] merged (default+local). {} on any error."""
    try:
        from splunk.clilib import cli_common
        return cli_common.getConfStanza("copilot", "threat_intel") or {}
    except Exception:
        return {}


def _threatintel_api_key(ctx, conf) -> str:
    """API key: storage/passwords (copilot_threatintel_api_key) preferred, conf
    plaintext fallback. None when neither is set."""
    try:
        import copilot_secrets
        k = copilot_secrets.get_secret(_session_key(ctx), "copilot_threatintel_api_key")
        if k:
            return k
    except Exception:
        pass
    return (conf.get("api_key") or "").strip() or None


@registry.tool()
def threat_intel(ctx: ToolContext, indicator: str, kind: str = "") -> str:
    """Look up an indicator (IP / domain / file hash) in the organization's
    configured external threat-intelligence service and return the raw verdict
    JSON for you to interpret (e.g. is this IP known-malicious, how many engines
    flag this hash) — use it to separate real threats from false positives.
    `kind` is one of ip|domain|hash (inferred when omitted).

    IMPORTANT: this sends the indicator to an EXTERNAL service, so it is disabled
    unless the operator enabled it and the egress policy permits it (off on cloud
    masking mode by default). Returns an explanatory error when disabled.
    Read-only."""
    if _b := _over_budget():
        return _b
    import copilot_threatintel as ti
    conf = _threatintel_conf()
    if not ti.egress_allowed(conf_bool(conf.get("enabled"), False), _MASK_MODE,
                             conf_bool(conf.get("allow_cloud_egress"), False)):
        _trace("threat_intel", False, error="egress_disabled")
        return json.dumps({"error": "threat-intel lookup is disabled by policy "
                           "(not enabled, or external egress not allowed in the current masking mode)"})
    try:
        ind, k = ti.normalize_indicator(indicator, kind)
    except ValueError as e:
        return json.dumps({"error": _failed("threat_intel", "bad_indicator", e)}, ensure_ascii=False)
    template = (conf.get("endpoint") or "").strip()
    if not template:
        _trace("threat_intel", False, error="no_endpoint")
        return json.dumps({"error": "no threat-intel endpoint is configured"})
    hosts = ti.parse_allowed_hosts(conf.get("allowed_hosts"))
    try:
        url = ti.render_endpoint(template, ind, k)
        ti.validate_endpoint_url(url, hosts)  # https + host whitelist (SSRF)
    except ValueError as e:
        msg = _failed("threat_intel", "endpoint_rejected", e, refused=True)  # SSRF guard
        return json.dumps({"error": f"endpoint rejected: {msg}"}, ensure_ascii=False)
    headers = {"Accept": "application/json"}
    auth_header = (conf.get("auth_header") or "").strip()
    api_key = _threatintel_api_key(ctx, conf)
    if auth_header and api_key:
        headers[auth_header] = api_key
    try:
        timeout = max(1, min(int(conf.get("timeout_seconds") or 8), 30))
    except (TypeError, ValueError):
        timeout = 8
    try:
        import requests
        # allow_redirects=False: validate_endpoint_url only vets the URL we send.
        # requests follows 3xx by default, so a redirecting endpoint would land
        # anywhere — including http:// or a link-local metadata address — after
        # the https + host-whitelist check already passed.
        resp = requests.get(url, headers=headers, timeout=timeout, allow_redirects=False)
    except Exception as e:
        msg = _failed("threat_intel", "request_failed", e)
        return json.dumps({"error": f"threat-intel request failed: {msg}"}, ensure_ascii=False)
    # Not masked: egress was already gated, and the AI needs the indicator's
    # verdict verbatim. Hard-truncated so a huge body can't blow up the turn.
    return _seen("threat_intel", {"indicator": ind, "kind": k, "http_status": resp.status_code,
                                  "response": ti.clip_response(resp.text)}, indicator_kind=k, http_status=resp.status_code)


if __name__ == "__main__":
    registry.run()
