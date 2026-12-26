# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Multi-provider LLM registry + failover health — Splunk port of the Elastic
sister app's llm_router.py (sync + integrated into the REST layer).

Model
-----
  * copilot.conf [llm]               = the PRIMARY provider (implicit priority 0)
                                       AND the source of shared generation params
                                       (temperature / max_tokens / response_language).
                                       Loaded as today by copilot_config.load_llm_config.
  * copilot.conf [llm_provider:<id>] = additional FAILOVER providers. Each carries
                                       base_url / model / timeout_seconds /
                                       priority (default 100) / enabled (1/0).
                                       The api_key lives in storage/passwords under
                                       `copilot_llm_provider_<id>` (encrypted; never
                                       in conf or KV), same as [llm].

copilot_router asks resolve_providers() for the ordered try-list, most-preferred
first:  [primary] + enabled extras (priority order). No extra stanzas -> just
[primary], i.e. ZERO behavior change from the single-provider world.

Runtime health is DURABLE (KV collection `copilot_llm_health`, one doc per
provider id) because REST handlers are short-lived subprocesses — an in-process
breaker can't remember a provider that failed in a *previous* request. down_until
marks a provider fast-skippable until a cooldown elapses; a probe is then allowed
through (half-open). copilot_tick runs an optional active ping to recover/mark
providers between user requests.

Everything is best-effort at the edges: a health read/write failure never blocks
an LLM call. The pure helpers (stanza parse, priority sort, down math, id
validation) carry no Splunk import, so `python copilot_providers.py` self-checks
offline.
"""

from __future__ import annotations

import logging
import re
import time

from copilot_secrets import delete_secret, get_secret, store_secret
from copilot_coded import CodedValueError
from copilot_syskey import system_key

logger = logging.getLogger(__name__)

APP_NAME = "rst_splunk_ai_copilot"
HEALTH_COLLECTION = "copilot_llm_health"
PROVIDER_STANZA_PREFIX = "llm_provider:"

# Sent by the UI in the api_key field when the admin did not retype the key —
# "keep the stored one" (same sentinel copilot_settings_handler uses).
KEEP_SENTINEL = "__keep__"

# Durable health thresholds (cross-request). Cooldown is longer than the router's
# in-process breaker (30s): this survives between requests, so it can keep a dead
# provider skipped for a while instead of re-probing on every single request.
HEALTH_FAIL_THRESHOLD = 3
HEALTH_COOLDOWN_S = 120.0

# Only these LLMError categories mean "the provider is unhealthy" — mirrors
# copilot_router._OUTAGE_CATEGORIES. Deterministic errors (auth/config/bad_json)
# are the operator's problem, not an outage: failing them over / marking down
# would just mask a misconfig.
_OUTAGE_CATEGORIES = frozenset({"timeout", "transport", "server", "rate_limit"})

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


# --------------------------------------------------------------------------- #
# Pure helpers (no Splunk import — offline self-checkable)
# --------------------------------------------------------------------------- #

def _cred_name(pid: str) -> str:
    return f"copilot_llm_provider_{pid}"


def _int(v, default):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return default


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def _truthy(v, default):
    if v is None or str(v).strip() == "":
        return default
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _clean_id(raw) -> str:
    pid = (raw or "").strip()
    if not pid:
        return ""
    if not _ID_RE.match(pid):
        raise ValueError(
            f"provider id 非法：{pid!r}（仅允许字母数字与 . _ -，且 ≤64 字符）"
        )
    return pid


def _validate_url(url: str) -> None:
    from urllib.parse import urlparse
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise CodedValueError("provider_base_url_invalid", url=repr(url))


def _parse_provider_stanza(pid: str, raw: dict):
    """conf stanza dict -> normalized meta (no api_key). None if incomplete."""
    base_url = (raw.get("base_url") or "").strip()
    model = (raw.get("model") or "").strip()
    if not base_url or not model:
        return None
    return {
        "id": pid,
        "base_url": base_url,
        "model": model,
        "timeout_seconds": _int(raw.get("timeout_seconds"), 0) or None,
        "priority": _int(raw.get("priority"), 100),
        "enabled": _truthy(raw.get("enabled"), True),
        "reasoning": (raw.get("reasoning") or "off").strip().lower() or "off",
    }


def is_down(health_doc, now=None) -> bool:
    """True if this provider is in cooldown (down_until in the future)."""
    if not health_doc:
        return False
    now = time.time() if now is None else now
    return _num(health_doc.get("down_until")) > now


def _was_unhealthy(prev) -> bool:
    if not prev:
        return False
    return _int(prev.get("consec_failures"), 0) > 0 or _num(prev.get("down_until")) > 0


# --------------------------------------------------------------------------- #
# Config (copilot.conf [llm_provider:*]) read/write
# --------------------------------------------------------------------------- #

def load_provider_metas(session_key) -> list:
    """All [llm_provider:*] stanzas -> list of meta dicts (no secrets), sorted by
    (priority, id). Best-effort: [] on any read error or if none configured."""
    from splunk import entity
    try:
        ents = entity.getEntities(
            ["configs", "conf-copilot"],
            namespace=APP_NAME, owner="nobody", sessionKey=session_key, count=-1,
        )
    except Exception as e:
        logger.warning("provider stanza enumerate failed: %s", e)
        return []
    metas = []
    for name, raw in ents.items():
        if not name.startswith(PROVIDER_STANZA_PREFIX):
            continue
        pid = name[len(PROVIDER_STANZA_PREFIX):].strip()
        if not pid:
            continue
        meta = _parse_provider_stanza(pid, dict(raw))
        if meta is None:
            logger.warning("provider '%s' incomplete (base_url/model empty), skipping", pid)
            continue
        metas.append(meta)
    metas.sort(key=lambda m: (m["priority"], m["id"]))
    return metas


def _conf_url(stanza=None) -> str:
    base = f"/servicesNS/nobody/{APP_NAME}/configs/conf-copilot"
    if stanza is None:
        return base
    from urllib.parse import quote
    return f"{base}/{quote(stanza, safe='')}"


def _conf_write(session_key, stanza, fields) -> None:
    """Create-or-update a conf stanza. Try create (POST to the collection with
    `name`); on 409 the stanza exists -> POST the fields to the stanza path."""
    import splunk.rest as rest
    sfields = {k: str(v) for k, v in fields.items() if v is not None}
    try:
        rest.simpleRequest(
            _conf_url(), sessionKey=system_key(session_key), method="POST",
            postargs={"name": stanza, **sfields}, raiseAllErrors=True,
        )
    except rest.splunk.RESTException as e:
        if getattr(e, "statusCode", None) != 409:
            raise
        rest.simpleRequest(
            _conf_url(stanza), sessionKey=system_key(session_key), method="POST",
            postargs=sfields, raiseAllErrors=True,
        )


def _conf_delete(session_key, stanza) -> None:
    import splunk.rest as rest
    rest.simpleRequest(
        _conf_url(stanza), sessionKey=system_key(session_key), method="DELETE", raiseAllErrors=True,
    )


def save_provider(session_key, fields: dict) -> str:
    """Create/update one [llm_provider:<id>] stanza + its api_key. Validates
    id / base_url / model. Returns the (cleaned) id."""
    pid = _clean_id(fields.get("id"))
    if not pid:
        raise CodedValueError("provider_id_required")
    base_url = (fields.get("base_url") or "").strip()
    model = (fields.get("model") or "").strip()
    if not base_url:
        raise CodedValueError("provider_base_url_required", provider=pid)
    if not model:
        raise CodedValueError("provider_model_required", provider=pid)
    _validate_url(base_url)
    api_key = fields.get("api_key")
    fresh_key = api_key and api_key != KEEP_SENTINEL
    has_key = bool(get_secret(session_key, _cred_name(pid))) if not fresh_key else True
    if not has_key:
        # New provider with no key on file and none supplied — it would be skipped
        # by resolve_providers. Reject BEFORE writing the stanza: writing first
        # left a keyless [llm_provider:<id>] behind on every rejected save.
        raise CodedValueError("provider_api_key_missing", provider=pid)
    if not fresh_key:
        from copilot_config import require_saved_base_url
        require_saved_base_url(base_url, *(m["base_url"] for m in load_provider_metas(session_key)
                                           if m["id"] == pid))

    conf = {
        "base_url": base_url,
        "model": model,
        "priority": _int(fields.get("priority"), 100),
        "enabled": "1" if _truthy(fields.get("enabled"), True) else "0",
    }
    ts = _int(fields.get("timeout_seconds"), 0)
    if ts > 0:
        conf["timeout_seconds"] = ts
    if fields.get("reasoning"):
        import copilot_llm_reasoning as _rs
        conf["reasoning"] = _rs.normalize_mode(fields.get("reasoning"))
    _conf_write(session_key, PROVIDER_STANZA_PREFIX + pid, conf)

    if fresh_key:
        store_secret(session_key, _cred_name(pid), api_key)
    return pid


def delete_provider(session_key, pid: str, kv=None) -> None:
    pid = _clean_id(pid)
    if not pid:
        raise CodedValueError("provider_id_required")
    _conf_delete(session_key, PROVIDER_STANZA_PREFIX + pid)
    delete_secret(session_key, _cred_name(pid))
    if kv is not None:
        try:
            kv.delete(HEALTH_COLLECTION, pid)
        except Exception as e:
            logger.debug("health delete(%s) failed: %s", pid, e)


# --------------------------------------------------------------------------- #
# Provider resolution — the ordered try-list handed to the router
# --------------------------------------------------------------------------- #

def resolve_providers(session_key, primary_cfg: dict) -> list:
    """Ordered provider cfgs the router should try, most-preferred first:
    [primary] + enabled extras (priority order). Each extra inherits the primary's
    shared generation params + its own base_url/model/api_key/timeout. No enabled
    extras -> [primary] only (single-provider back-compat)."""
    primary = dict(primary_cfg)
    primary.setdefault("_provider_id", "primary")
    out = [primary]

    shared = {k: primary_cfg.get(k) for k in ("max_tokens", "temperature", "response_language")}
    for meta in load_provider_metas(session_key):
        if not meta["enabled"]:
            continue
        api_key = get_secret(session_key, _cred_name(meta["id"]))
        if not api_key:
            logger.warning("provider '%s' has no stored api_key, skipping", meta["id"])
            continue
        pcfg = dict(shared)
        pcfg.update({
            "_provider_id": meta["id"],
            "provider": "openai-compatible",
            "base_url": meta["base_url"],
            "model": meta["model"],
            "api_key": api_key,
            "timeout_seconds": meta["timeout_seconds"] or primary_cfg.get("timeout_seconds"),
            "reasoning": meta.get("reasoning", "off"),
        })
        out.append(pcfg)
    return out


# --------------------------------------------------------------------------- #
# Durable health (KV copilot_llm_health)
# --------------------------------------------------------------------------- #

def load_health(kv) -> dict:
    """{provider_id: doc} snapshot. {} on any error (health is best-effort)."""
    try:
        rows = kv.query(HEALTH_COLLECTION, limit=500)
    except Exception as e:
        logger.debug("llm health read failed: %s", e)
        return {}
    return {r.get("provider_id"): r for r in rows if r.get("provider_id")}


def _upsert(kv, pid, doc) -> None:
    try:
        kv.upsert(HEALTH_COLLECTION, pid, doc)
    except Exception as e:
        logger.debug("llm health upsert(%s) failed: %s", pid, e)


def mark_ok(kv, pid, prev, force=False) -> None:
    """Clear a provider's health. To avoid a KV write on every healthy call, only
    writes when the provider was previously unhealthy — unless force=True (the
    active probe always records a fresh last_ok_at)."""
    if not force and not _was_unhealthy(prev):
        return
    prev = _fresh(kv, pid, prev)
    _upsert(kv, pid, {
        "provider_id": pid,
        "last_ok_at": time.time(),
        "last_fail_at": _num(prev.get("last_fail_at")),
        "consec_failures": 0,
        "down_until": 0,
        "last_error": "",
        "total_calls": _int(prev.get("total_calls"), 0) + 1,
        "total_failures": _int(prev.get("total_failures"), 0),
    })


def _fresh(kv, pid, prev):
    """Re-read the health doc right before a read-modify-write.

    `prev` is a snapshot taken by the router BEFORE a multi-second LLM call. Two
    concurrent requests that both fail would each compute consec_failures = 1
    from the same stale snapshot, so the counter never reaches
    HEALTH_FAIL_THRESHOLD and the durable breaker never arms — precisely under
    the concurrent load it exists for. Re-reading shrinks the lost-update window
    from "the whole request" to "one KV round-trip". KV store has no CAS, so it
    cannot be closed entirely; see the residual-window note in the audit."""
    try:
        doc = kv.get(HEALTH_COLLECTION, pid)
    except Exception:
        doc = None
    return doc or prev or {}


def record_failure(kv, pid, prev, err) -> None:
    """Bump a provider's failure count; arm down_until once the threshold trips.
    No-op for deterministic (non-outage) errors — those aren't health problems."""
    if getattr(err, "category", "server") not in _OUTAGE_CATEGORIES:
        return
    prev = _fresh(kv, pid, prev)
    consec = _int(prev.get("consec_failures"), 0) + 1
    down_until = (
        time.time() + HEALTH_COOLDOWN_S
        if consec >= HEALTH_FAIL_THRESHOLD
        else _num(prev.get("down_until"))
    )
    _upsert(kv, pid, {
        "provider_id": pid,
        "last_ok_at": _num(prev.get("last_ok_at")),
        "last_fail_at": time.time(),
        "consec_failures": consec,
        "down_until": down_until,
        "last_error": str(err)[:300],
        "total_calls": _int(prev.get("total_calls"), 0) + 1,
        "total_failures": _int(prev.get("total_failures"), 0) + 1,
    })


# --------------------------------------------------------------------------- #
# Settings UI support + active probe
# --------------------------------------------------------------------------- #

def _health_view(h) -> dict:
    """Health doc -> UI-facing view (best-effort, missing fields default sanely)."""
    h = h or {}
    return {
        "down": is_down(h),
        "consec_failures": _int(h.get("consec_failures"), 0),
        "down_until": _num(h.get("down_until")),
        "last_ok_at": _num(h.get("last_ok_at")),
        "last_fail_at": _num(h.get("last_fail_at")),
        "last_error": (h.get("last_error") or "")[:200],
        # AI 配置页的「可用率」卡按这两个累计数算。
        "total_calls": _int(h.get("total_calls"), 0),
        "total_failures": _int(h.get("total_failures"), 0),
    }


def list_providers(session_key, kv=None) -> list:
    """Non-secret provider metas + health, for the Settings page. Primary ([llm])
    is NOT included — it stays on the existing LLM Provider card."""
    metas = load_provider_metas(session_key)
    health = load_health(kv) if kv is not None else {}
    out = []
    for m in metas:
        out.append({
            **m,
            "key_configured": bool(get_secret(session_key, _cred_name(m["id"]))),
            "health": _health_view(health.get(m["id"], {})),
        })
    return out


def health_summary(session_key, kv=None) -> list:
    """Primary + enabled failover providers with durable health, for a global
    status lattice (top-bar dot per provider). Unlike list_providers this INCLUDES
    the primary [llm] provider — the one actually used when healthy — so an
    at-a-glance indicator reflects real LLM reachability from any page. Best-effort:
    the primary entry is always returned (health-only) even if its cfg can't load
    or no probe has run yet (health.last_ok_at==0 -> "未探测"). Secrets never leak."""
    health = load_health(kv) if kv is not None else {}
    model = ""
    try:
        from copilot_config import load_llm_config
        model = ((load_llm_config(session_key) or {}).get("model") or "")
    except Exception as e:
        logger.debug("health_summary: primary cfg unavailable: %s", e)
    out = [{
        "id": "primary",
        "primary": True,
        "model": model,
        "health": _health_view(health.get("primary", {})),
    }]
    for m in load_provider_metas(session_key):
        if not m["enabled"]:
            continue
        out.append({
            "id": m["id"],
            "primary": False,
            "model": m["model"],
            "priority": m["priority"],
            "health": _health_view(health.get(m["id"], {})),
        })
    return out


def test_provider(session_key, fields: dict) -> dict:
    """Ping a provider (submitted fields, or stored key when api_key blank)."""
    from copilot_config import make_client, require_saved_base_url
    from copilot_llm import LLMError
    base_url = (fields.get("base_url") or "").strip()
    model = (fields.get("model") or "").strip()
    api_key = fields.get("api_key")
    if not api_key or api_key == KEEP_SENTINEL:
        pid = _clean_id(fields.get("id"))
        require_saved_base_url(base_url, *(m["base_url"] for m in load_provider_metas(session_key)
                                           if m["id"] == pid))
        try:
            api_key = get_secret(session_key, _cred_name(_clean_id(fields.get("id"))))
        except ValueError:
            api_key = None
    if not (base_url and model and api_key):
        return {"ok": False, "error": "base_url / model / api_key 均不能为空"}
    cfg = {"base_url": base_url, "model": model, "api_key": api_key}
    try:
        t0 = time.time()
        make_client(cfg, timeout_seconds=30).ping()
        return {"ok": True, "latency_ms": int((time.time() - t0) * 1000), "model": model}
    except LLMError as e:
        return {"ok": False, "error": str(e)}
    except Exception as e:  # config etc.
        return {"ok": False, "error": str(e)}


def tick_probe(kv, session_key) -> None:
    """Active health probe (copilot_tick job): ping every enabled provider
    (primary + extras) and refresh copilot_llm_health. Best-effort — one bad
    provider never aborts the rest or the tick."""
    from copilot_config import load_llm_config, make_client
    from copilot_llm import LLMError
    try:
        primary = load_llm_config(session_key)
    except Exception as e:
        # A fresh install has no LLM until the AI settings page is filled in;
        # that is expected, so don't log it every tick.
        if getattr(e, "code", None) in ("llm_not_configured", "llm_api_key_missing"):
            logger.debug("llm health probe skipped: %s", getattr(e, "code"))
        else:
            logger.info("llm health probe skipped: primary cfg unavailable: %s", e)
        return
    providers = resolve_providers(session_key, primary)
    health = load_health(kv)
    for pcfg in providers:
        pid = pcfg.get("_provider_id", "primary")
        try:
            make_client(pcfg, timeout_seconds=15).ping()
            mark_ok(kv, pid, health.get(pid, {}), force=True)
        except LLMError as e:
            record_failure(kv, pid, health.get(pid, {}), e)
        except Exception as e:
            logger.debug("llm health probe %s non-LLM error: %s", pid, e)


# --------------------------------------------------------------------------- #
# Offline self-check
# --------------------------------------------------------------------------- #

class _Err(Exception):
    def __init__(self, category):
        super().__init__(category)
        self.category = category


class _FakeKV:
    def __init__(self):
        self.docs = {}

    def upsert(self, collection, key, doc):
        self.docs[key] = doc

    def query(self, collection, limit=200):
        return list(self.docs.values())

    def delete(self, collection, key):
        self.docs.pop(key, None)


def demo():
    # ---- pure parse / normalize ------------------------------------------
    assert _parse_provider_stanza("x", {"base_url": "", "model": "m"}) is None
    assert _parse_provider_stanza("x", {"base_url": "http://h/v1"}) is None
    m = _parse_provider_stanza("x", {"base_url": "http://h/v1", "model": "m"})
    assert m["priority"] == 100 and m["enabled"] is True and m["timeout_seconds"] is None, m
    m2 = _parse_provider_stanza("y", {"base_url": "u", "model": "m", "priority": "5",
                                       "enabled": "0", "timeout_seconds": "45"})
    assert m2["priority"] == 5 and m2["enabled"] is False and m2["timeout_seconds"] == 45

    # priority sort (pure): (priority, id)
    metas = [{"id": "b", "priority": 5}, {"id": "a", "priority": 5}, {"id": "c", "priority": 1}]
    metas.sort(key=lambda x: (x["priority"], x["id"]))
    assert [x["id"] for x in metas] == ["c", "a", "b"], metas

    # ---- truthy / int / id / url -----------------------------------------
    assert _truthy(None, True) and not _truthy("0", True) and _truthy("yes", False)
    assert _int("7", 0) == 7 and _int(None, 3) == 3 and _int("x", 9) == 9
    assert _cred_name("p1") == "copilot_llm_provider_p1"
    assert _clean_id("  good-1.x_y ") == "good-1.x_y"
    for bad in ("bad id", "a/b", "-lead", "x" * 65):
        try:
            _clean_id(bad)
            assert False, f"expected reject {bad!r}"
        except ValueError:
            pass
    for bad_url in ("ftp://h", "notaurl", "http://"):
        try:
            _validate_url(bad_url)
            assert False, f"expected reject {bad_url}"
        except ValueError:
            pass
    _validate_url("https://api.example/v1")  # ok

    # ---- down math -------------------------------------------------------
    assert is_down({"down_until": 100}, now=50) is True
    assert is_down({"down_until": 100}, now=150) is False
    assert is_down({}, now=50) is False
    assert _was_unhealthy({"consec_failures": 1}) and not _was_unhealthy({})

    # ---- health record: threshold arms down_until; non-outage is a no-op --
    kv = _FakeKV()
    prev = {}
    for i in range(HEALTH_FAIL_THRESHOLD - 1):
        record_failure(kv, "p", prev, _Err("timeout"))
        prev = kv.docs["p"]
        assert _num(prev["down_until"]) == 0, (i, prev)
    record_failure(kv, "p", prev, _Err("server"))
    prev = kv.docs["p"]
    assert prev["consec_failures"] == HEALTH_FAIL_THRESHOLD
    assert _num(prev["down_until"]) > time.time(), prev
    assert is_down(prev) is True

    # deterministic error (auth) does NOT touch health
    kv2 = _FakeKV()
    record_failure(kv2, "q", {}, _Err("auth"))
    assert "q" not in kv2.docs, kv2.docs

    # recovery clears down_until; healthy->healthy is a no-op unless forced
    mark_ok(kv, "p", prev)
    assert _num(kv.docs["p"]["down_until"]) == 0 and kv.docs["p"]["consec_failures"] == 0
    kv3 = _FakeKV()
    mark_ok(kv3, "fresh", {})           # was healthy -> skip write
    assert "fresh" not in kv3.docs
    mark_ok(kv3, "fresh", {}, force=True)  # probe -> always writes
    assert "fresh" in kv3.docs

    # ---- health view: pure projection, missing doc -> safe defaults ------
    v = _health_view(None)
    assert v["down"] is False and v["last_ok_at"] == 0 and v["last_error"] == ""
    vd = _health_view({"down_until": time.time() + 99, "consec_failures": "4",
                       "last_error": "x" * 300})
    assert vd["down"] is True and vd["consec_failures"] == 4 and len(vd["last_error"]) == 200

    print("copilot_providers self-check OK")


if __name__ == "__main__":
    demo()
