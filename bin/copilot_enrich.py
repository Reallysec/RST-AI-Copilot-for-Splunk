# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Asset / identity enrichment — turn an alert's host/user/ip into real business
asset context, so investigate/triage stop guessing "affected assets".

Ported from the Elastic sister app's enrich/* package, re-targeted to Splunk:

  resolver chain (命中即返回, never fake precision):
    from_doc            0-query — read rst.asset.* already stamped on the event
      -> ES lookup      Splunk Enterprise Security asset/identity lookups
      -> KV fallback    copilot_assets / copilot_identities (CSV import)
      -> None

The ES path is probed once; if the ES lookups aren't installed the chain quietly
degrades to KV-only (双路兼容 per the plan). Egress gate: real asset values are
injected into the LLM prompt ONLY in private/airgapped masking mode.

Pure normalization + CSV validation live here with no Splunk imports, so the
self-check runs offline (python copilot_enrich.py). Search/KV happen through
injected session_key / KVStore.
"""

import hashlib
import json
import threading
import time

# --- masking mode constants (kept local so this module imports offline) -----
MODE_PRIVATE = "private"
MODE_AIRGAPPED = "airgapped"

# --- entity normalization (pure) --------------------------------------------

def _first(v):
    if isinstance(v, list):
        v = v[0] if v else ""
    return str(v or "").strip()


def _dig(raw, *fields):
    """Read the first present field. Splunk rows may carry either literal dotted
    keys ('host.name') or nested dicts ({'host': {'name': ...}}); try both."""
    for f in fields:
        if f in raw and raw[f] not in (None, ""):
            return raw[f]
        node = raw
        ok = True
        for part in f.split("."):
            if isinstance(node, dict) and part in node:
                node = node[part]
            else:
                ok = False
                break
        if ok and node not in (None, ""):
            return node
    return None


def normalize_host(v):
    v = _first(v).lower()
    if not v:
        return []
    short = v.split(".")[0]
    return [v] if short == v else [v, short]


def normalize_user(v):
    v = _first(v)
    if "\\" in v:            # DOMAIN\user
        v = v.split("\\", 1)[1]
    if "@" in v:            # user@domain UPN
        v = v.split("@", 1)[0]
    return v.lower()


def normalize_ip(v):
    return _first(v)


_HOST_FIELDS = ("host.name", "host.hostname", "host", "dvc", "dest")
_USER_FIELDS = ("user.name", "user", "src_user")
_IP_FIELDS = ("source.ip", "host.ip", "destination.ip", "src_ip", "src", "dest_ip")


def extract_entities(raw):
    """(kind, keys, value) tuples in priority order: host, user, ip."""
    out = []
    hv = _dig(raw, *_HOST_FIELDS)
    if hv:
        keys = normalize_host(hv)
        if keys:
            out.append(("host", tuple(keys), _first(hv)))
    uv = _dig(raw, *_USER_FIELDS)
    if uv:
        k = normalize_user(uv)
        if k:
            out.append(("user", (k,), _first(uv)))
    iv = _dig(raw, *_IP_FIELDS)
    if iv:
        k = normalize_ip(iv)
        if k:
            out.append(("ip", (k,), k))
    return out


# --- source 1: enrich-processor fields already on the event (0 query) -------

def from_doc(raw):
    name = _dig(raw, "rst.asset.name")
    if not name:
        return None
    return {
        "business_name": str(name),
        "criticality": _dig(raw, "rst.asset.criticality"),
        "category": _dig(raw, "rst.asset.category"),
        "owner": _dig(raw, "rst.asset.owner"),
        "department": _dig(raw, "rst.asset.department"),
        "source": "enrich",
        "confidence": "high",
        "candidates": 1,
    }


# --- source 2: Splunk Enterprise Security asset/identity lookups ------------
# Standard ES lookups: asset_lookup_by_str (key -> nt_host/dns/owner/priority/
# category/bunit), identity_lookup_expanded (identity -> email/bunit/category/
# priority). Probed once; unavailable -> KV-only degrade.

_es_available = None  # None=unprobed, True/False after first probe

_SAFE_KEY = None  # compiled lazily


def _safe_lookup_value(val):
    import re
    global _SAFE_KEY
    if _SAFE_KEY is None:
        _SAFE_KEY = re.compile(r'^[A-Za-z0-9._@\-]{1,256}$')
    return bool(_SAFE_KEY.match(val or ""))


def _es_probe(session_key):
    global _es_available
    if _es_available is not None:
        return _es_available
    try:
        from copilot_schema import oneshot
        # `| inputlookup <missing>` does NOT raise in oneshot (the error goes to the
        # job's messages, not an exception) — it just yields 0 rows, so it can't tell
        # "empty lookup" from "no lookup". Probe the lookup *definition* via REST
        # instead: a row comes back only when the transform actually exists.
        rows = oneshot(
            session_key,
            '| rest /servicesNS/-/-/data/transforms/lookups splunk_server=local count=0 '
            '| search title="asset_lookup_by_str" | head 1',
            count=1)
        _es_available = bool(rows)
    except Exception:
        _es_available = False
    return _es_available


def _es_lookup(kind, keys, session_key):
    if not _es_probe(session_key):
        return None
    from copilot_schema import oneshot
    if kind == "user":
        lookup, field, conf = "identity_lookup_expanded", "identity", "high"
    elif kind == "host":
        lookup, field, conf = "asset_lookup_by_str", "key", "high"
    else:
        lookup, field, conf = "asset_lookup_by_str", "key", "medium"
    for key in keys:
        if not _safe_lookup_value(key):
            continue
        spl = f'| inputlookup {lookup} where {field}="{key}" | head 1'
        try:
            rows = oneshot(session_key, spl, count=1)
        except Exception:
            return None  # lookup errored mid-chain — degrade
        if rows:
            return _es_row_to_ctx(rows[0], conf, kind)
    return None


def _es_row_to_ctx(src, confidence, kind=None):
    return {
        "kind": kind,
        "business_name": src.get("nt_host") or src.get("dns") or src.get("name")
        or src.get("email") or src.get("nick"),
        "criticality": src.get("priority"),
        "category": src.get("category"),
        "owner": src.get("owner"),
        "department": src.get("bunit"),
        "source": "es",
        "confidence": confidence,
        "candidates": 1,
    }


# --- source 3: KV fallback (CSV import) -------------------------------------

ASSETS_COLL = "copilot_assets"
IDENTITIES_COLL = "copilot_identities"
_KV_FIELDS = ("criticality", "category", "owner", "department")


def _kv_lookup(kind, keys, kv):
    if kind == "user":
        coll, query, conf = IDENTITIES_COLL, {"user_key": keys[0]}, "high"
    elif kind == "host":
        # keys field holds an array; KV matches membership on a scalar equality.
        coll, query, conf = ASSETS_COLL, {"keys": {"$in": list(keys)}}, "high"
    else:
        coll, query, conf = ASSETS_COLL, {"ip": keys[0]}, "medium"
    try:
        rows = kv.query(coll, query=query, limit=5)
    except Exception:
        return None
    if not rows:
        return None
    src = rows[0]
    ctx = {
        "kind": kind,
        "business_name": src.get("name") or src.get("business_name"),
        "source": "csv",
        "confidence": conf,
        "candidates": len(rows),
    }
    for f in _KV_FIELDS:
        ctx[f] = src.get(f)
    return ctx


# --- resolver (in-process TTL cache, gradient chain) ------------------------

_TTL_SECONDS = 300
_CACHE_MAX = 256  # bound: a long-lived handler resolving many distinct entities
# would otherwise grow _cache without limit (expired entries only overwrite on the
# same key recurring). Evict oldest when full. Locked — handlers are multi-threaded.
_cache = {}  # key -> (expiry_monotonic, ctx|None)
_LOCK = threading.Lock()


def clear_cache():
    with _LOCK:
        _cache.clear()


def _resolve_entity(kind, keys, session_key, kv):
    ctx = _es_lookup(kind, keys, session_key)
    if ctx:
        return ctx
    return _kv_lookup(kind, keys, kv)


def resolve(raw, session_key, kv, now=None):
    now = time.monotonic() if now is None else now
    ctx = from_doc(raw)
    if ctx:
        return ctx
    for kind, keys, _val in extract_entities(raw):
        ckey = f"{kind}:{'|'.join(keys)}"
        with _LOCK:
            cached = _cache.get(ckey)
        if cached and cached[0] > now:
            if cached[1]:
                return cached[1]
            continue
        result = _resolve_entity(kind, keys, session_key, kv)
        with _LOCK:
            if len(_cache) >= _CACHE_MAX and ckey not in _cache:
                oldest = min(_cache, key=lambda k: _cache[k][0])
                _cache.pop(oldest, None)
            _cache[ckey] = (now + _TTL_SECONDS, result)
        if result:
            return result
    return None


# --- prompt context + egress gate -------------------------------------------

def format_block(ctx):
    parts = []
    if ctx.get("criticality"):
        parts.append(f"重要度 {ctx['criticality']}")
    if ctx.get("category"):
        parts.append(f"类别 {ctx['category']}")
    if ctx.get("owner"):
        parts.append(f"owner {ctx['owner']}")
    if ctx.get("department"):
        parts.append(f"部门 {ctx['department']}")
    if (ctx.get("candidates") or 1) > 1:
        parts.append(f"{ctx['candidates']} 个候选")
    detail = "，".join(parts)
    name = ctx.get("business_name") or "(未命名资产)"
    return (f"涉及资产:{name}"
            f"（{detail};来源 {ctx.get('source')},置信 {ctx.get('confidence')}）")


_IPISH = None  # compiled lazily


def _looks_ip(v):
    import re
    global _IPISH
    if _IPISH is None:
        _IPISH = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$|:')  # v4 dotted or any v6 colon
    return bool(_IPISH.match(v or ""))


def entity_raw(value, kind=None):
    """Build a minimal event dict from a bare entity string a tool caller passed,
    so resolve()/asset_context_block can enrich it. `kind` in {host,user,ip};
    inferred when omitted (IP-shaped -> ip; contains @ or \\ -> user; else host).
    The chosen field must be one extract_entities() reads for that kind."""
    v = _first(value)
    if not kind:
        if _looks_ip(v):
            kind = "ip"
        elif "@" in v or "\\" in v:
            kind = "user"
        else:
            kind = "host"
    kind = kind.lower()
    if kind == "ip":
        return {"src_ip": v}
    if kind == "user":
        return {"user.name": v}
    return {"host.name": v}


def asset_context_block(raw, session_key, kv, mode):
    """Egress gate: return a prompt line with REAL asset context only when the
    LLM is on-prem/trusted (masking mode private/airgapped). Cloud mode -> None.
    Best-effort — never raises into the prompt path."""
    if mode not in (MODE_PRIVATE, MODE_AIRGAPPED):
        return None
    try:
        ctx = resolve(raw, session_key, kv)
    except Exception:
        return None
    if not ctx:
        return None
    # The owner is a person: masked like any username (a reversible placeholder
    # while a request vault is active; airgapped masks nothing). Criticality,
    # category, department and the business name are asset facts and stay.
    from copilot_masking import mask_field_samples
    if ctx.get("owner"):
        ctx = dict(ctx, owner=mask_field_samples("owner", [str(ctx["owner"])], mode)[0])
    # A user entity's "business name" is the person: the identity CSV's `name`
    # (full name) or, from ES identity_lookup_expanded, the email / nick. Left in
    # clear it re-identifies the masked user. Host / IP assets keep theirs.
    name = ctx.get("business_name")
    if ctx.get("kind") == "user" and name:
        rule = "email" if "@" in str(name) else "user"
        ctx = dict(ctx, business_name=mask_field_samples(rule, [str(name)], mode)[0])
    return format_block(ctx)


# --- CSV import (security boundary: validate-all-then-write) -----------------

MAX_BYTES = 2_000_000
MAX_ROWS = 50_000
ASSET_COLUMNS = {"name", "criticality", "category", "owner", "department", "host", "ip"}
IDENTITY_COLUMNS = {"name", "criticality", "category", "owner", "department", "user"}


class CsvImportError(ValueError):
    """Raised naming the offending row/column. No partial write."""


def _parse_and_validate(text, kind):
    import csv as _csv
    import io
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise CsvImportError(f"CSV 超过大小上限（{MAX_BYTES} 字节）")
    if kind == "assets":
        allowed = ASSET_COLUMNS
    elif kind == "identities":
        allowed = IDENTITY_COLUMNS
    else:
        raise CsvImportError(f"未知导入类型 '{kind}'（应为 assets / identities）")
    reader = _csv.DictReader(io.StringIO(text))
    cols = set(reader.fieldnames or [])
    unknown = cols - allowed
    if unknown:
        raise CsvImportError(f"包含不允许的列: {', '.join(sorted(unknown))}")
    rows = []
    for i, row in enumerate(reader, start=2):  # row 1 is the header
        if len(rows) >= MAX_ROWS:
            raise CsvImportError(f"行数超过上限（{MAX_ROWS}）")
        clean = {k: str(v) for k, v in row.items() if k in allowed and v is not None}
        if not clean.get("name"):
            raise CsvImportError(f"第 {i} 行缺少 name")
        rows.append(clean)
    return rows


def _to_doc(row, kind):
    doc = {k: v for k, v in row.items() if k not in ("host", "ip", "user")}
    if kind == "assets":
        if row.get("host"):
            doc["keys"] = normalize_host(row["host"])
        if row.get("ip"):
            doc["ip"] = normalize_ip(row["ip"])
    else:
        doc["user_key"] = normalize_user(row.get("user", "") or row["name"])
    return doc


def _doc_id(kind, doc):
    """Stable id from the JOIN identity so re-import upserts, not duplicates."""
    if kind == "assets":
        keys = sorted(doc.get("keys") or [])
        ip = doc.get("ip") or ""
        # No host and no ip -> no stable JOIN identity. Without a fallback every
        # such row hashes to the same id ([[],""]) and they overwrite each other
        # on import. Dedup by name instead so distinct nameless-host assets survive.
        ident = [keys, ip] if (keys or ip) else ["name", doc.get("name") or ""]
    else:
        ident = doc.get("user_key") or ""
    blob = json.dumps(ident, ensure_ascii=False, sort_keys=True)
    return hashlib.sha1(blob.encode("utf-8")).hexdigest()


def import_csv(text, kind, kv):
    """Validate the whole CSV, then batch-upsert into the KV collection.
    Raises CsvImportError before any write on a bad sheet."""
    rows = _parse_and_validate(text, kind)  # raises before any write
    coll = ASSETS_COLL if kind == "assets" else IDENTITIES_COLL
    now = time.time()
    # Dedup by _key: rows sharing an identity upsert to one KV doc, so counting
    # raw rows would over-report `indexed`. Last row wins (matches upsert order).
    by_key = {}
    for row in rows:
        doc = _to_doc(row, kind)
        doc["_key"] = _doc_id(kind, doc)
        doc["ts"] = now
        by_key[doc["_key"]] = doc
    docs = list(by_key.values())
    if docs:
        kv.batch_save(coll, docs)
    return {"indexed": len(docs), "collection": coll}


# --- inventory: the read-only face of the two tables (the Elastic edition enrich/inventory.py) --
# Answers "what did I import" and "is it being used" for the 资产台账 page. Kept
# off the resolve() request path: these run when an admin opens the page, not
# on every investigation.

KINDS = ("assets", "identities")
COVERAGE_SAMPLE = 500
MAX_LIMIT = 200
_SEARCH_FIELDS = ("name", "owner", "department", "category", "ip", "user_key")


def _row_matches(row, terms):
    """All terms must appear (AND) in one of the human-remembered columns or the
    join keys — like the Elastic edition's simple_query_string over the same field list."""
    hay = " ".join(str(row.get(f) or "") for f in _SEARCH_FIELDS)
    hay += " " + " ".join(row.get("keys") or [])
    hay = hay.lower()
    return all(t in hay for t in terms)


def list_entries(kind, q, limit, after, kv):
    """One page of imported rows: {total, rows, next}. Offset paging — this is a
    hand-maintained table, not an event stream."""
    if kind not in KINDS:
        raise ValueError(f"unknown kind: {kind}")
    limit = max(1, min(int(limit or 50), MAX_LIMIT))
    after = max(0, int(after or 0))
    coll = ASSETS_COLL if kind == "assets" else IDENTITIES_COLL
    try:
        rows = kv.query_all(coll)
    except Exception:  # noqa: BLE001 — collection empty / absent = no data, not an error
        rows = []
    terms = [t for t in (q or "").lower().split() if t]
    if terms:
        rows = [r for r in rows if _row_matches(r, terms)]
    rows.sort(key=lambda r: str(r.get("name") or "").lower())
    page = rows[after:after + limit]
    out = [{"id": r.get("_key"), **{k: v for k, v in r.items() if k not in ("_key", "_user", "ts")}}
           for r in page]
    nxt = after + len(out)
    return {"total": len(rows), "rows": out, "next": nxt if nxt < len(rows) else None}


def _subject_kind(field):
    f = (field or "").lower()
    if f.startswith("user") or f.endswith("user"):
        return "user"
    if "ip" in f:
        return "ip"
    return "host"


def coverage(alerts, session_key, kv):
    """Share of recent alerts whose subject resolves through the chain (ES lookup
    or CSV). Denominator = alerts WITH a subject; ratio None when none had one."""
    out = {"sampled": len(alerts), "with_subject": 0, "matched": 0, "ratio": None}
    subjects = []
    for a in alerts:
        value = str(a.get("subject_value") or "").strip()
        if value:
            subjects.append((_subject_kind(a.get("subject_field")), value))
    out["with_subject"] = len(subjects)
    if not subjects:
        return out
    matched = 0
    for kind, value in subjects:  # resolve() caches per entity, so dupes are cheap
        try:
            if resolve(entity_raw(value, kind), session_key, kv):
                matched += 1
        except Exception:  # noqa: BLE001
            continue
    out["matched"] = matched
    out["ratio"] = round(matched / len(subjects), 3)
    return out


def counts(kv):
    out = {}
    for kind in KINDS:
        coll = ASSETS_COLL if kind == "assets" else IDENTITIES_COLL
        try:
            out[kind] = len(kv.query_all(coll))
        except Exception:  # noqa: BLE001
            out[kind] = 0
    return out


def demo():
    """Offline self-check: normalization + join-key agreement + CSV validation."""
    # inventory: AND-terms filter, offset paging, next=None on the last page
    class _KV:
        def query_all(self, coll, **_):
            return [{"_key": "1", "name": "Web-07", "owner": "李四", "keys": ["web-07"]},
                    {"_key": "2", "name": "财务DB-01", "owner": "张三", "keys": ["win-db01"], "ip": "203.0.113.5"}]
        def query(self, *a, **k):
            return []
    page = list_entries("assets", None, 1, 0, _KV())
    assert page["total"] == 2 and page["next"] == 1 and page["rows"][0]["id"] == "1", page
    assert list_entries("assets", "张三 db01", 50, 0, _KV())["total"] == 1
    assert list_entries("assets", "nomatch", 50, 0, _KV())["rows"] == []
    assert counts(_KV()) == {"assets": 2, "identities": 2}
    clear_cache()
    cov = coverage([{"subject_field": "dest", "subject_value": "web-07"},
                    {"subject_field": "user", "subject_value": "nobody"},
                    {"subject_field": "dest", "subject_value": ""}], "SK", _KV())
    assert cov["sampled"] == 3 and cov["with_subject"] == 2 and cov["matched"] == 0 and cov["ratio"] == 0.0, cov
    assert coverage([{"subject_field": None, "subject_value": None}], "SK", _KV())["ratio"] is None
    clear_cache()
    assert normalize_host("WIN-DB01.corp.local") == ["win-db01.corp.local", "win-db01"]
    assert normalize_host("router") == ["router"]
    assert normalize_user("CORP\\Alice") == "alice"
    assert normalize_user("bob@corp.local") == "bob"

    # import + lookup must agree on the doc id (re-import upserts)
    rows = _parse_and_validate("name,host,criticality\nDB01,win-db01.corp.local,high\n", "assets")
    doc = _to_doc(rows[0], "assets")
    assert doc["keys"] == ["win-db01.corp.local", "win-db01"], doc
    id1 = _doc_id("assets", doc)
    id2 = _doc_id("assets", _to_doc(_parse_and_validate(
        "name,host\nDB01-RENAMED,win-db01.corp.local\n", "assets")[0], "assets"))
    assert id1 == id2, "same host must upsert regardless of name"

    # nameless-host assets (no host, no ip) must NOT collide into one id
    da = _to_doc(_parse_and_validate("name,criticality\nPrinterA,low\n", "assets")[0], "assets")
    db = _to_doc(_parse_and_validate("name,criticality\nPrinterB,low\n", "assets")[0], "assets")
    assert _doc_id("assets", da) != _doc_id("assets", db), "distinct nameless assets must not overwrite"

    # _dig: flat dotted key and nested dict both resolve
    assert _dig({"host.name": "h1"}, "host.name") == "h1"
    assert _dig({"host": {"name": "h2"}}, "host.name") == "h2"

    # egress gate: cloud -> None without touching the resolver
    assert asset_context_block({"host.name": "x"}, "SK", None, "cloud") is None

    # entity_raw: inferred kind + the field it emits must be one extract_entities
    # actually reads for that kind (so a tool-supplied bare string enriches).
    assert entity_raw("10.1.2.3") == {"src_ip": "10.1.2.3"}
    assert entity_raw("CORP\\alice") == {"user.name": "CORP\\alice"}
    assert entity_raw("bob@corp.local") == {"user.name": "bob@corp.local"}
    assert entity_raw("web01") == {"host.name": "web01"}
    assert entity_raw("web01", kind="user") == {"user.name": "web01"}
    assert extract_entities(entity_raw("10.1.2.3"))[0][0] == "ip"
    assert extract_entities(entity_raw("CORP\\alice"))[0][0] == "user"
    assert extract_entities(entity_raw("web01"))[0][0] == "host"

    # unknown column rejected before any write
    try:
        _parse_and_validate("name,evil\na,b\n", "assets")
        assert False, "should reject unknown column"
    except CsvImportError:
        pass

    # format_block renders the Chinese asset line
    line = format_block({"business_name": "DB01", "criticality": "high",
                         "owner": "ops", "source": "csv", "confidence": "high"})
    assert line.startswith("涉及资产:DB01"), line
    print("copilot_enrich self-check OK")


if __name__ == "__main__":
    demo()
