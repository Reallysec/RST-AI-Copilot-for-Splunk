# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Splunk metadata reads (indexes / sourcetypes / fields) shared by the field
dictionary handler and the schema-aware NL→SPL handler. Runs read-only oneshot
searches via splunk.rest (no external splunklib dependency)."""

import json
import re
import threading
import time

import splunk.rest as rest

APP_NAME = "rst_splunk_ai_copilot"

# The index list rarely changes; cache it in the persistent handler process so
# every NL→SPL generation doesn't re-pay the eventcount scan. Per-process AND
# per-user: the oneshot runs as the requesting user (RBAC-filtered), so the
# cache MUST be keyed by user or one user's index/field set leaks to another.
_IDX_CACHE: dict = {}
_IDX_TTL = 600.0

# Sourcetype lists (per index) and field summaries (per index+sourcetype) are
# also stable over a session and expensive to recompute on every generation —
# cache them with a shorter TTL keyed by their scope. Bounded to avoid unbounded
# growth in a long-lived handler process.
_ST_CACHE: dict = {}
_ST_TTL = 300.0
_FIELD_CACHE: dict = {}
_FIELD_TTL = 180.0
_CACHE_MAX_KEYS = 256
_CACHE_LOCK = threading.Lock()  # persistent handlers are multi-threaded; the
# min()-scan eviction iterates the cache dict, which another thread mutating it
# turns into "dictionary changed size during iteration". Guard all access.


def _cache_get(cache: dict, key, ttl: float):
    with _CACHE_LOCK:
        entry = cache.get(key)
    if entry and (time.time() - entry[0]) < ttl:
        return entry[1]
    return None


def _cache_put(cache: dict, key, value):
    with _CACHE_LOCK:
        if len(cache) >= _CACHE_MAX_KEYS:
            # Evict the oldest entry — cheap LRU-ish bound, order doesn't matter much
            # for correctness since everything is TTL'd anyway.
            oldest = min(cache, key=lambda k: cache[k][0])
            cache.pop(oldest, None)
        cache[key] = (time.time(), value)

# index / sourcetype names get interpolated into SPL — hard-restrict the charset
# so a value can't break out of the term and inject commands.
SAFE_NAME = re.compile(r"^[A-Za-z0-9_.:*-]{1,128}$")

EARLIEST = "-24h"
SAMPLE_EVENTS = 500


def is_safe_name(name) -> bool:
    return bool(name) and bool(SAFE_NAME.match(name))


def _int(v):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


def oneshot(session_key, spl, count=0, earliest=None, latest=None, timeout=None, max_time=None):
    """Blocking oneshot search → list[dict]. Raises on transport/JSON error.
    `earliest`/`latest` are Splunk time modifiers (`-30d@d`, epoch, ISO) applied
    as the job's time bounds — they cover generating commands too, which an
    in-SPL `earliest=` would not. A oneshot returns only the fields the SPL
    names (search mode doesn't change that, measured on 10.4.1): end the SPL
    with `| fields *` to get search-time KV. `timeout` (seconds) bounds the
    wait for splunkd; past it the call raises. `max_time` (seconds) makes Splunk
    finalize the search itself and return what it has found by then."""
    postargs = {
        "search": spl,
        "exec_mode": "oneshot",
        "output_mode": "json",
        "count": str(count),
    }
    if earliest:
        postargs["earliest_time"] = str(earliest)
    if latest:
        postargs["latest_time"] = str(latest)
    if max_time:
        postargs["max_time"] = str(max_time)
    _resp, content = rest.simpleRequest(
        f"/servicesNS/nobody/{APP_NAME}/search/jobs",
        sessionKey=session_key,
        postargs=postargs,
        method="POST",
        raiseAllErrors=True,
        **({"timeout": timeout} if timeout else {}),
    )
    data = json.loads(content)
    return data.get("results", []) or []


def list_indexes(session_key, use_cache=True, user=""):
    if use_cache:
        cached = _cache_get(_IDX_CACHE, user, _IDX_TTL)
        if cached is not None:
            return cached
    spl = "| eventcount summarize=false index=* index=_* | search count>0 | fields index count | sort - count"
    rows = oneshot(session_key, spl)
    data = [{"index": r.get("index", ""), "count": _int(r.get("count"))} for r in rows]
    if use_cache:
        _cache_put(_IDX_CACHE, user, data)
    return data


def list_sourcetypes(session_key, index, use_cache=True, user=""):
    if use_cache:
        cached = _cache_get(_ST_CACHE, (user, index), _ST_TTL)
        if cached is not None:
            return cached
    spl = f"| metadata type=sourcetypes index={index} | sort - totalCount | fields sourcetype totalCount lastTime"
    rows = oneshot(session_key, spl)
    data = [
        {
            "sourcetype": r.get("sourcetype", ""),
            "count": _int(r.get("totalCount")),
            "last_time": r.get("lastTime", ""),
        }
        for r in rows
    ]
    if use_cache:
        _cache_put(_ST_CACHE, (user, index), data)
    return data


_IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")


def _field_type(name, count, numeric_count, samples):
    """number / ip / time / string —— 对应 Elastic 版字段字典的类型筛选档位。"""
    if count and numeric_count == count:
        return "number"
    if samples and all(_IP_RE.match(v) for v in samples):
        return "ip"
    if name in ("_time", "timestamp", "date") or name.endswith("_time"):
        return "time"
    return "string"


def list_fields(session_key, index, sourcetype, use_cache=True, user=""):
    if use_cache:
        cached = _cache_get(_FIELD_CACHE, (user, index, sourcetype), _FIELD_TTL)
        if cached is not None:
            return cached
    spl = (
        f"search index={index} sourcetype={sourcetype} earliest={EARLIEST} "
        f"| head {SAMPLE_EVENTS} | fieldsummary maxvals=5 "
        f"| fields field count distinct_count numeric_count values"
    )
    rows = oneshot(session_key, spl)
    out = []
    for r in rows:
        samples = []
        values = []
        raw_vals = r.get("values")
        if raw_vals:
            try:
                parsed = json.loads(raw_vals) if isinstance(raw_vals, str) else raw_vals
                for v in parsed[:5]:
                    if isinstance(v, dict):
                        val = str(v.get("value", ""))[:80]
                        samples.append(val)
                        values.append({"value": val, "count": _int(v.get("count"))})
            except (ValueError, TypeError):
                pass
        name = r.get("field", "")
        count = _int(r.get("count"))
        out.append({
            "field": name,
            "count": count,
            "distinct_count": _int(r.get("distinct_count")),
            "samples": samples,
            # 字段字典页用：样本带次数 + 推断类型（Splunk 没有 mapping，只能从采样猜）。
            "values": values,
            "type": _field_type(name, count, _int(r.get("numeric_count")), samples),
        })
    out.sort(key=lambda x: x["count"], reverse=True)
    if use_cache:
        _cache_put(_FIELD_CACHE, (user, index, sourcetype), out)
    return out


# Index picked but no sourcetype: when the index holds only a few sourcetypes,
# send each one's field names too. Without them the plain (non-agentic) engine,
# which the fallback and Splunkbase packages run, guesses names such as
# `outbound_bytes` for `bytes_out` and the query returns nothing. Capped so a
# busy index costs at most this many (cached) fieldsummary searches.
AUTO_FIELDS_MAX_SOURCETYPES = 5
AUTO_FIELDS_PER_SOURCETYPE = 25


def _fields_block(session_key, index, sourcetype, max_fields, mask_mode, user):
    """'index=... sourcetype=... 近24h 的真实字段' block, or '' when nothing comes back."""
    fields = list_fields(session_key, index, sourcetype, user=user)
    if not fields:
        return ""
    samples_mask = None
    if mask_mode:
        try:
            # Field-NAME-aware: redacts a 'password'/'ssn'/'user' field's samples
            # by category even when the value itself matches no content regex.
            # Plain content masking (mask_samples) leaked those to the LLM.
            from copilot_masking import mask_field_samples
            samples_mask = mask_field_samples
        except Exception:
            samples_mask = None
    lines = []
    for f in fields[:max_fields]:
        s = f["samples"][:3]
        if samples_mask:
            s = samples_mask(f["field"], s, mask_mode)
        samp = ", ".join(s)
        lines.append(f"- {f['field']}" + (f"（如 {samp}）" if samp else ""))
    return f"index={index} sourcetype={sourcetype} 近24h 的真实字段（字段名 + 采样值）:\n" + "\n".join(lines)


def build_schema_context(session_key, index=None, sourcetype=None, max_indexes=40, max_fields=60, mask_mode=None, user="") -> str:
    """Produce a compact, prompt-friendly schema overview. Best-effort: any
    backend hiccup yields an empty string rather than raising — schema is a
    hint, it must never block generation. When mask_mode is given, field
    sample values are redacted before they enter the prompt. `user` keys the
    metadata cache so RBAC-filtered results never cross users."""
    index = index if (index and is_safe_name(index)) else None
    sourcetype = sourcetype if (sourcetype and is_safe_name(sourcetype)) else None
    parts = []
    try:
        idxs = list_indexes(session_key, user=user)
        if idxs:
            listed = ", ".join(f"{r['index']}" for r in idxs[:max_indexes])
            parts.append(f"系统中可用的 index: {listed}")
    except Exception:
        return ""  # no index list → don't bother with the rest

    if index:
        sts = []
        try:
            sts = list_sourcetypes(session_key, index, user=user) or []
            if sts:
                listed = ", ".join(f"{r['sourcetype']}" for r in sts[:max_indexes])
                parts.append(f"index={index} 下的 sourcetype: {listed}")
        except Exception:
            pass
        if sourcetype:
            targets, per = [sourcetype], max_fields
        elif 0 < len(sts) <= AUTO_FIELDS_MAX_SOURCETYPES:
            targets = [r["sourcetype"] for r in sts if is_safe_name(r.get("sourcetype") or "")]
            per = AUTO_FIELDS_PER_SOURCETYPE
        else:
            targets, per = [], 0
        for st in targets:
            try:
                block = _fields_block(session_key, index, st, per, mask_mode, user)
                if block:
                    parts.append(block)
            except Exception:
                pass

    return "\n".join(parts)
