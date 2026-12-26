# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Feishu notification layer — config + durable delivery outbox + tick worker.

Splunk port of the Elastic notify/ package (config.py + outbox.py), collapsing
its asyncio worker into a tick job (copilot_notify:tick_outbox) and its two ES
indices into KV collections:

  copilot_notify_config      single doc _key="config": schedule + targets[]
  copilot_notify_deliveries  one doc per (kind × ref × target): the outbox

Per hard constraints: secrets go to storage/passwords (copilot_secrets), NOT KV
(KV keeps only secret_set:bool). Feishu is external, so alert subjects are masked
before egress. Delivery is idempotent (enqueue _key) + retrying (exp backoff) +
dead-lettering. The pure helpers (validation, backoff, filtering, state machine)
carry no Splunk import so `python copilot_notify.py` self-checks offline.
"""

from __future__ import annotations

import json
import logging
import math
import time

import copilot_channels as channels
from copilot_coded import CodedError, CodedValueError
from copilot_severity import SEVERITY_ORDER, rank as _sev_rank  # noqa: F401  (re-exported)

CONFIG_COLL = "copilot_notify_config"
DELIVERIES_COLL = "copilot_notify_deliveries"
LEASES_COLL = "copilot_notify_leases"
CONFIG_KEY = "config"

logger = logging.getLogger(__name__)

# Single-holder delivery lease TTL. A member that dies mid-send holds its lease
# until this elapses; the next tick then reclaims and retries (at-least-once).
_LEASE_TTL = 300.0

_DEFAULT_THRESHOLD = "high"

MAX_ATTEMPTS = 6
_BASE_BACKOFF = 30.0
_MAX_BACKOFF = 3600.0
_DUE_BATCH = 20

_SECRET_PREFIX = "notify_secret_"
# The global SMTP password (one per install, not per target) lives in the same
# storage/passwords slot family; email deliveries carry secret_key=this.
SMTP_SECRET_KEY = "notify_smtp_password"


def _secret_key(tid: str) -> str:
    return f"{_SECRET_PREFIX}{tid}"


# --- pure helpers ------------------------------------------------------------

def sev_rank(sev) -> int:
    # unknown=_DEFAULT_THRESHOLD ("high"): an alert we can't classify must still
    # reach the on-call, so it ranks AT the default threshold rather than being
    # filtered out. Deliberately the opposite of copilot_analysis, which maps
    # unknown -> "info" because it only renders a list.
    return _sev_rank(sev, unknown=_DEFAULT_THRESHOLD)


def _valid_periods():
    from copilot_reports import PERIODS
    return PERIODS


def validate_periods(periods):
    if not isinstance(periods, list):
        raise CodedValueError("notify_periods_not_list")
    valid = _valid_periods()
    out = []
    for p in periods:
        if p not in valid:
            raise CodedValueError("notify_period_unknown", period=p, choices=", ".join(valid))
        if p not in out:
            out.append(p)
    return out


def validate_target_input(t, existing=None):
    if not (t.get("name") or "").strip():
        raise CodedValueError("notify_name_required")
    merged = t
    if existing and not (t.get("webhook_url") or "").strip():
        merged = {**t, "webhook_url": existing.get("webhook_url", "")}
    channels.validate_target(merged)  # per-channel endpoint validation (URL whitelist / SMTP / SSRF)
    validate_periods(t.get("periods", []))
    thr = (t.get("alert_severity_threshold") or _DEFAULT_THRESHOLD).lower()
    if thr not in SEVERITY_ORDER:
        raise CodedValueError("notify_threshold_invalid", threshold=thr)


def _backoff_seconds(attempts: int, now=None) -> float:
    now = time.time() if now is None else now
    raw = min(_BASE_BACKOFF * (2 ** max(0, attempts - 1)), _MAX_BACKOFF)
    jitter = raw * 0.15 * ((now * 1000) % 100 / 100 - 0.5) * 2  # +/-15%, no RNG
    return max(5.0, raw + jitter)


# Terminal delivery states. Nothing may transition OUT of these.
TERMINAL_STATUSES = ("sent", "dead")


def apply_finish(src: dict, *, ok: bool, error: str = "", retryable: bool = False, now=None) -> dict:
    """Pure delivery state transition (sent / failed+backoff / dead). Mutates and
    returns `src` so the outcome is unit-testable without KV.

    Terminal states are absorbing. Without this guard a second settle on an
    already-`sent` delivery (two workers that both believed they held the lease,
    or a late failure callback arriving after a success) would flip it back to
    `failed`, put it back in the `_due` query, and deliver the SAME alert again.
    Delivery is the one place where a backwards transition is externally visible
    — the SOC gets a duplicate page."""
    now = time.time() if now is None else now
    if src.get("status") in TERMINAL_STATUSES:
        return src  # absorbing; no rollback out of sent/dead
    src["updated_at"] = now
    if ok:
        src["status"] = "sent"
        src["sent_at"] = now
        src["last_error"] = ""
        return src
    src["attempts"] = int(src.get("attempts", 0)) + 1
    src["last_error"] = (error or "")[:400]
    if not retryable or src["attempts"] >= int(src.get("max_attempts", MAX_ATTEMPTS)):
        src["status"] = "dead"
    else:
        src["status"] = "failed"
        src["next_attempt_at"] = now + _backoff_seconds(src["attempts"], now)
    return src


# --- config (KV single doc) --------------------------------------------------

def _default_config():
    return {"_key": CONFIG_KEY, "schedule": {"periods": [], "hour": 9, "tz": "Asia/Shanghai"},
            "alert_severity_threshold": _DEFAULT_THRESHOLD, "targets": [], "smtp": {}}


def _read_config(kv):
    # No try/except: an unreadable KV store (KVUnavailable) must not look like
    # "no config", or a save_* read-modify-write would write the defaults over
    # the saved targets / SMTP / schedule.
    doc = kv.get(CONFIG_COLL, CONFIG_KEY)
    if not doc:
        return _default_config()
    doc.setdefault("targets", [])
    # A hand-edited schedule that isn't a dict (or whose periods aren't a list)
    # counts as the default: nothing scheduled, instead of raising in every tick.
    if not isinstance(doc.get("schedule"), dict):
        doc["schedule"] = {"periods": [], "hour": 9}
    periods = doc["schedule"].get("periods")
    doc["schedule"]["periods"] = [p for p in periods if isinstance(p, str)] if isinstance(periods, list) else []
    doc["schedule"].setdefault("tz", "Asia/Shanghai")
    # hour outside 0-23 (or non-numeric) would raise in push_due_at; a non-string
    # tz breaks the schedule form. str(tz) keeps _zone's behaviour (it str()s too).
    try:
        hour = int(doc["schedule"].get("hour", 9))
    except (TypeError, ValueError, OverflowError):
        hour = 9
    doc["schedule"]["hour"] = hour if 0 <= hour <= 23 else 9
    tz = doc["schedule"]["tz"]
    if tz is not None and not isinstance(tz, str):
        doc["schedule"]["tz"] = str(tz)
    doc.setdefault("alert_severity_threshold", _DEFAULT_THRESHOLD)
    doc.setdefault("smtp", {})
    doc.setdefault("tickets", {})
    return doc


# --- config write serialization ---------------------------------------------
# Every config mutation is read-modify-write on ONE doc (_key="config") holding
# the whole targets[] array. KV store has no CAS and no per-field update, so two
# admins saving different targets concurrently silently lose one edit — and
# upsert_target writes the target's secret to storage/passwords BEFORE the KV
# write, so the loser also leaves an orphaned secret behind.
#
# Serialize with the only atomic primitive available (unique-_key insert). Short
# TTL: these are interactive admin actions, and a holder that dies must not lock
# the settings page for five minutes.
_CONFIG_LOCK_KEY = "config-write"
_CONFIG_LOCK_TTL = 15.0


class ConfigBusy(CodedError, RuntimeError):
    """Another writer holds the config lock. Caller should surface a retry."""

    def __init__(self):
        super().__init__("notify_config_busy")


class _config_lock:
    """`with _config_lock(kv):` — raises ConfigBusy if someone else is writing."""

    def __init__(self, kv):
        self._kv = kv
        self._owned = False

    def __enter__(self):
        now = time.time()
        doc = {"_key": _CONFIG_LOCK_KEY, "exp": now + _CONFIG_LOCK_TTL, "ts": now}
        try:
            if self._kv.insert_if_absent(LEASES_COLL, _CONFIG_LOCK_KEY, doc):
                self._owned = True
                return self
            held = self._kv.get(LEASES_COLL, _CONFIG_LOCK_KEY)
            if held and float(held.get("exp", 0) or 0) > now:
                raise ConfigBusy()
            # Expired holder: reclaim through the same generation-scoped token the
            # delivery lease uses, so two waiters can't both take it.
            rk = _reclaim_key(_CONFIG_LOCK_KEY, (held or {}).get("exp", 0))
            if not self._kv.insert_if_absent(LEASES_COLL, rk, {"_key": rk, "ts": now}):
                raise ConfigBusy()
            self._kv.delete(LEASES_COLL, _CONFIG_LOCK_KEY)
            if not self._kv.insert_if_absent(LEASES_COLL, _CONFIG_LOCK_KEY, doc):
                raise ConfigBusy()
        except CodedError:
            raise  # ConfigBusy, or KVUnavailable from the held-lock read
        except Exception as e:
            # Not acquired, and someone may hold the lock: writing anyway could
            # lose their edit. A retryable "KV unavailable", not a confusing
            # "busy". ponytail: a failure after the reclaim marker is taken
            # leaves ConfigBusy until _sweep_reclaim_markers drops it (<= 15 min).
            raise CodedError("kv_unavailable") from e
        self._owned = True
        return self

    def __exit__(self, *exc):
        if not self._owned:
            return False  # never free a lock this writer does not hold
        try:
            self._kv.delete(LEASES_COLL, _CONFIG_LOCK_KEY)
        except Exception:
            pass
        return False


def _redact_target(t):
    """Wire shape = the Elastic edition NotifyTarget: the webhook URL never leaves the server
    (for WeCom / Slack / Teams the key IS the URL), only its host + set-flag;
    email targets expose `recipients`. Legacy per-target smtp_* stay hidden."""
    from urllib.parse import urlparse
    out = {k: v for k, v in t.items()
           if k not in ("secret_enc", "webhook_url", "smtp_host", "smtp_port", "smtp_tls",
                        "email_from", "email_to")}
    out.setdefault("secret_set", bool(t.get("secret_set")))
    ch = out.get("channel") or channels.DEFAULT_CHANNEL
    out["channel"] = ch
    if ch == "email":
        out["recipients"] = channels.recipients_of(t)
    else:
        url = (t.get("webhook_url") or "").strip()
        out["webhook_set"] = bool(url)
        out["webhook_host"] = (urlparse(url).hostname or "") if url else ""
    return out


def _redact_smtp(smtp):
    smtp = smtp or {}
    return {k: smtp.get(k) for k in ("host", "port", "security", "username", "from_addr", "from_name")
            if smtp.get(k) not in (None, "")} | {"password_set": bool(smtp.get("password_set"))}


def get_config(kv, *, redact=True):
    cfg = _read_config(kv)
    if redact:
        import copilot_tickets
        cfg = {**cfg, "targets": [_redact_target(t) for t in cfg.get("targets", [])],
               "smtp": _redact_smtp(cfg.get("smtp")),
               "tickets": copilot_tickets.redact(cfg.get("tickets"))}
    return cfg


def save_tickets(kv, session_key, tickets):
    """Ticketing block (ServiceNow / Jira). Token -> storage/passwords
    (copilot_tickets.TOKEN_KEY); blank keeps the stored one, clear_token wipes."""
    import copilot_secrets
    import copilot_tickets
    record = copilot_tickets.validate_config(tickets, copilot_tickets.conf().get("allowed_hosts"))
    with _config_lock(kv):
        cfg = _read_config(kv)
        prev = cfg.get("tickets") or {}
        if tickets.get("token"):
            copilot_secrets.store_secret(session_key, copilot_tickets.TOKEN_KEY, str(tickets["token"]))
            record["token_set"] = True
        elif tickets.get("clear_token"):
            copilot_secrets.delete_secret(session_key, copilot_tickets.TOKEN_KEY)
            record["token_set"] = False
        elif prev.get("token_set") and (prev.get("provider"), prev.get("base_url")) != \
                (record.get("provider"), record.get("base_url")):
            # A stored secret must not follow a new destination.
            raise CodedValueError("tickets_token_needed")
        else:
            record["token_set"] = bool(prev.get("token_set"))
        cfg["tickets"] = record
        kv.upsert(CONFIG_COLL, CONFIG_KEY, cfg)
    return get_config(kv)


def tickets_context(kv, session_key):
    """(config, token) for a ticket call; raises TicketError when unconfigured."""
    import copilot_secrets
    import copilot_tickets
    cfg = _read_config(kv).get("tickets") or {}
    if not cfg.get("provider"):
        raise copilot_tickets.TicketError("tickets_not_configured")
    token = copilot_secrets.get_secret(session_key, copilot_tickets.TOKEN_KEY) if cfg.get("token_set") else None
    if not token:
        raise copilot_tickets.TicketError("tickets_not_configured", "ticket_token_missing")
    return cfg, token


def save_schedule(kv, schedule, now=None):
    periods = validate_periods(schedule.get("periods", []))
    try:
        hour = int(schedule.get("hour", 9))
    except (TypeError, ValueError):
        raise CodedValueError("notify_hour_not_int")
    if not 0 <= hour <= 23:
        raise CodedValueError("notify_hour_range")
    with _config_lock(kv):
        cfg = _read_config(kv)          # read INSIDE the lock, not before it
        prev = cfg.get("schedule") or {}
        tz = validate_tz(schedule.get("tz") or prev.get("tz") or "Asia/Shanghai")
        # enabled_at gates the report-push catch-up: a period enabled now never
        # catches up a boundary whose push came due before it was enabled. A period
        # saved before 2.0.13 has no stamp and counts as enabled now.
        now = time.time() if now is None else now
        since, was = _enabled_since(prev), set(prev.get("periods") or [])
        enabled_at = {p: since.get(p, now) if p in was else now for p in periods}
        cfg["schedule"] = {"periods": periods, "hour": hour, "tz": tz, "enabled_at": enabled_at}
        thr = str(schedule.get("alert_severity_threshold", "")).lower()
        if thr in SEVERITY_ORDER:
            cfg["alert_severity_threshold"] = thr
        kv.upsert(CONFIG_COLL, CONFIG_KEY, cfg)
    return get_config(kv)


def save_smtp(kv, session_key, smtp):
    """Global SMTP block. Password -> storage/passwords (SMTP_SECRET_KEY), never
    KV; blank keeps the stored one, clear_password wipes it."""
    import copilot_secrets
    channels.validate_smtp(smtp)
    record = {
        "host": str(smtp.get("host") or "").strip(),
        "port": int(smtp.get("port")),
        "security": str(smtp.get("security") or "starttls").lower(),
        "username": str(smtp.get("username") or "").strip(),
        "from_addr": str(smtp.get("from_addr") or "").strip(),
        "from_name": str(smtp.get("from_name") or "").strip(),
    }
    with _config_lock(kv):
        cfg = _read_config(kv)
        prev = cfg.get("smtp") or {}
        if smtp.get("password"):
            copilot_secrets.store_secret(session_key, SMTP_SECRET_KEY, str(smtp["password"]))
            record["password_set"] = True
        elif smtp.get("clear_password"):
            copilot_secrets.delete_secret(session_key, SMTP_SECRET_KEY)
            record["password_set"] = False
        elif prev.get("password_set") and (prev.get("host"), prev.get("port")) != (record["host"], record["port"]):
            # A stored secret must not follow a new destination.
            raise CodedValueError("smtp_password_needed")
        else:
            record["password_set"] = bool(prev.get("password_set"))
        cfg["smtp"] = record
        kv.upsert(CONFIG_COLL, CONFIG_KEY, cfg)
    return get_config(kv)


def upsert_target(kv, session_key, target):
    """Create (no id) or update (existing id) a Feishu target. Secret is stored in
    storage/passwords, never KV. Blank secret on update keeps the stored one;
    clear_secret=true wipes it."""
    import secrets as _secrets
    import copilot_secrets
    lock = _config_lock(kv)
    lock.__enter__()
    try:
        tid = (target.get("id") or "").strip()
        existing = next((t for t in _read_config(kv).get("targets", []) if t.get("id") == tid), None) if tid else None
        validate_target_input(target, existing)
        return _upsert_target_locked(kv, session_key, target, _secrets, copilot_secrets)
    finally:
        lock.__exit__(None, None, None)


def _upsert_target_locked(kv, session_key, target, _secrets, copilot_secrets):
    """Body of upsert_target, run under the config write lock. Read-modify-write
    on the single config doc is only safe while nobody else is writing it."""
    cfg = _read_config(kv)
    targets = cfg.get("targets", [])
    tid = (target.get("id") or "").strip()
    now = time.time()
    sched_periods = (cfg.get("schedule") or {}).get("periods") or []
    deliverable_before = {p for p in sched_periods if _targets_for_period(cfg, p)}

    idx = next((i for i, t in enumerate(targets) if t.get("id") == tid), -1) if tid else -1
    existing = targets[idx] if idx >= 0 else {}
    record = {
        "name": target["name"].strip(),
        "channel": channels.normalize_channel(target),
        # Editing never echoes the URL back (it is the credential for WeCom /
        # Slack / Teams), so a blank webhook_url on update = keep the stored one.
        "webhook_url": (target.get("webhook_url") or "").strip() or (existing.get("webhook_url") or ""),
        "periods": validate_periods(target.get("periods", [])),
        "alert_severity_threshold": (target.get("alert_severity_threshold") or _DEFAULT_THRESHOLD).lower(),
        "enabled": bool(target.get("enabled", True)),
    }
    # Email targets are a recipient list; the SMTP server is global (save_smtp).
    if record["channel"] == "email":
        record["recipients"] = channels.recipients_of(target)
        record["webhook_url"] = ""
    elif not record["webhook_url"]:
        raise CodedValueError("webhook_url_required")
    if idx >= 0:
        record["id"] = tid
        record["created_at"] = existing.get("created_at", now)
        record["updated_at"] = now
        if target.get("secret"):
            copilot_secrets.store_secret(session_key, _secret_key(tid), str(target["secret"]))
            record["secret_set"] = True
        elif target.get("clear_secret"):
            copilot_secrets.delete_secret(session_key, _secret_key(tid))
            record["secret_set"] = False
        else:
            record["secret_set"] = bool(existing.get("secret_set"))
        targets[idx] = record
    else:
        tid = _secrets.token_hex(6)
        record["id"] = tid
        record["created_at"] = now
        record["updated_at"] = now
        if target.get("secret"):
            copilot_secrets.store_secret(session_key, _secret_key(tid), str(target["secret"]))
            record["secret_set"] = True
        else:
            record["secret_set"] = False
        targets.append(record)

    cfg["targets"] = targets
    # A scheduled period only becomes deliverable once an enabled target is bound
    # to it: restart its enabled_at then, so the catch-up never pushes a boundary
    # that came due while the period had nowhere to go.
    newly = [p for p in sched_periods if p not in deliverable_before and _targets_for_period(cfg, p)]
    if newly:
        sched = cfg["schedule"]
        cfg["schedule"] = {**sched, "enabled_at": {**_enabled_since(sched), **{p: now for p in newly}}}
    kv.upsert(CONFIG_COLL, CONFIG_KEY, cfg)
    return get_config(kv)


def delete_target(kv, session_key, target_id):
    import copilot_secrets
    with _config_lock(kv):
        cfg = _read_config(kv)
        targets = cfg.get("targets", [])
        remaining = [t for t in targets if t.get("id") != target_id]
        if len(remaining) == len(targets):
            return False
        cfg["targets"] = remaining
        kv.upsert(CONFIG_COLL, CONFIG_KEY, cfg)
    # Secret removal AFTER the KV write commits: the reverse order would orphan
    # the target (config still lists it, its secret is gone) if the write lost.
    copilot_secrets.delete_secret(session_key, _secret_key(target_id))
    return True


def _targets_for_period(cfg, period):
    return [t for t in cfg.get("targets", [])
            if t.get("enabled") and period in (t.get("periods") or [])]


def _targets_for_alert(cfg, severity):
    rank = sev_rank(severity)
    return [t for t in cfg.get("targets", [])
            if t.get("enabled") and sev_rank(t.get("alert_severity_threshold")) <= rank]


# --- outbox (KV) -------------------------------------------------------------

def enqueue(kv, kind, ref, target, body, now=None, smtp=None, strict=False):
    """Queue one delivery, idempotent on _key='{kind}:{ref}:{tid}'. Returns True if
    newly queued (insert_if_absent lost -> already queued/sent this ref+target).
    `smtp` = the global SMTP block (email targets only). A KV error returns False
    too, unless `strict`: then it raises so the caller can tell it from a dedup hit."""
    now = time.time() if now is None else now
    tid = target.get("id") or "?"
    doc_id = f"{kind}:{ref}:{tid}"
    ch = channels.normalize_channel(target)
    is_email = ch == "email"
    doc = {
        "_key": doc_id, "kind": kind, "ref": ref, "target_id": tid,
        "target_name": target.get("name"), "webhook_url": target.get("webhook_url"),
        "channel": ch,
        # Denormalized send-relevant fields (channel + endpoint) so the worker
        # can deliver without re-reading config.
        "endpoint": json.dumps(channels.send_fields(target, smtp=smtp), ensure_ascii=False),
        "secret_set": bool((smtp or {}).get("password_set")) if is_email else bool(target.get("secret_set")),
        "secret_key": SMTP_SECRET_KEY if is_email else _secret_key(tid),
        "body": json.dumps(body, ensure_ascii=False),
        "status": "queued", "attempts": 0, "max_attempts": MAX_ATTEMPTS,
        "next_attempt_at": now, "created_at": now, "updated_at": now, "last_error": "",
    }
    try:
        return bool(kv.insert_if_absent(DELIVERIES_COLL, doc_id, doc))
    except Exception:
        if strict:
            raise
        return False


def dispatch_report(kv, session_key, report, boundary_key, lang="zh", cfg=None, strict=False):
    cfg = _read_config(kv) if cfg is None else cfg
    period = report.get("period", "")
    targets = _targets_for_period(cfg, period)
    if not targets:
        return 0
    ref = f"{period}-{boundary_key}"
    base = _base_url()
    # Render per target — each channel has a native payload shape.
    return sum(1 for t in targets
               if enqueue(kv, "report", ref, t,
                          channels.render_report(channels.normalize_channel(t), report, base_url=base, lang=lang),
                          smtp=cfg.get("smtp"), strict=strict))


def _boundary_start(period, now):
    from datetime import datetime, timedelta, timezone
    dt = datetime.fromtimestamp(now, timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    if period == "weekly":
        dt -= timedelta(days=dt.weekday())  # ISO week starts Monday, as boundary_key's %G-W%V
    elif period == "monthly":
        dt = dt.replace(day=1)
    return dt


_TZ_WARNED: set = set()


def _zone(tz):
    """ZoneInfo(tz), or UTC with a warning when it can't resolve (unknown name,
    or a runtime without a tz database — Splunk's bundled Python on Windows may
    lack tzdata). Warned once per tz per process, and at most hourly across
    tick processes (marker file, as the enabled_at stamp warning)."""
    from datetime import timezone
    name = str(tz or "UTC").strip() or "UTC"
    if name.upper() == "UTC":
        return timezone.utc
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(name)
    except Exception:
        if name not in _TZ_WARNED:
            _TZ_WARNED.add(name)
            if _warn_due(f"tz_warned.{name}", time.time()):
                logger.warning("notify schedule tz %r can't be resolved (unknown or no tz database); "
                               "scheduled pushes use UTC hours", name)
        return timezone.utc


def _tz_database_available() -> bool:
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo("Asia/Shanghai")
        return True
    except Exception:
        return False


def validate_tz(tz) -> str:
    """Schedule save: reject a tz the runtime can't resolve — but only when it has
    a tz database at all; without one every name fails, so accept and warn."""
    name = str(tz or "").strip()
    if name.upper() == "UTC":
        return name
    if len(name) > 64:
        raise CodedValueError("notify_tz_unknown", tz=name[:64])
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo(name)
        return name
    except Exception:
        if _tz_database_available():
            raise CodedValueError("notify_tz_unknown", tz=name)
    logger.warning("no tz database in this runtime; schedule tz %r saved unchecked, pushes use UTC hours", name)
    return name


def push_due_at(period, now, hour, tz) -> float:
    """Epoch of the first `hour`:00 in `tz` at or after the period's current UTC
    boundary start. Always inside the boundary (a day is the shortest period).
    Unknown tz / no tz database -> UTC (warned once per tz)."""
    from datetime import timedelta
    start = _boundary_start(period, now)
    local = start.astimezone(_zone(tz))
    cand = local.replace(hour=int(hour), minute=0, second=0, microsecond=0)
    if cand < local:
        cand += timedelta(days=1)
    return cand.timestamp()


def _enabled_since(sched) -> dict:
    """schedule.enabled_at as {period: epoch}, keeping only numeric values. A
    hand-edited non-dict / non-numeric value counts as missing (= just enabled,
    no catch-up) instead of raising inside the tick."""
    raw = sched.get("enabled_at") if isinstance(sched, dict) else None
    if not isinstance(raw, dict):
        return {}
    return {p: float(v) for p, v in raw.items()
            if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)}


_WARN_EVERY_S = 3600.0


def _warn_marker(name) -> str:
    # Each tick is a fresh scripted-input process, so the hourly limit must live
    # outside it: a marker file's mtime ($SPLUNK_HOME/var/run, like audit_sinks).
    import os
    import re
    import tempfile
    home = os.environ.get("SPLUNK_HOME")
    d = os.path.join(home, "var", "run", "rst_copilot") if home else tempfile.gettempdir()
    return os.path.join(d, re.sub(r"[^A-Za-z0-9._-]", "_", str(name))[:96])


def _warn_due(name, now) -> bool:
    """True at most once per _WARN_EVERY_S per marker name (touches the marker).
    An unwritable marker never hides the warning (fails open: logs every tick)."""
    import os
    path = _warn_marker(name)
    try:
        if now - os.path.getmtime(path) < _WARN_EVERY_S:
            return False
    except OSError:
        pass
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a"):
            pass
        os.utime(path, (now, now))
    except OSError:
        pass
    return True


def notify_language(session_key) -> str:
    """Language of every push card (report + alert): copilot.conf [reports]
    language — one key, no separate notification setting."""
    import copilot_reports
    return copilot_reports.report_language(session_key)


def dispatch_alert(kv, session_key, alert, ref, lang=None):
    """Enqueue an alert to targets whose threshold it meets. Feishu is external →
    the subject is masked before rendering (cloud masks IP/host; airgapped no-op).
    ``lang`` (zh | en) overrides notify_language for the card chrome — an
    on-demand push from the UI follows the requesting user's language."""
    cfg = _read_config(kv)
    targets = _targets_for_alert(cfg, alert.get("severity", "info"))
    if not targets:
        return 0
    safe = _mask_alert(session_key, alert)
    if safe is None:
        return 0
    base = _base_url()
    lang = lang or notify_language(session_key)
    return sum(1 for t in targets
               if enqueue(kv, "alert", ref, t,
                          channels.render_alert(channels.normalize_channel(t), safe, base_url=base, lang=lang),
                          smtp=cfg.get("smtp")))


def _base_url():
    import os
    return (os.environ.get("RST_PUBLIC_BASE_URL") or "").strip()


def _mask_alert(session_key, alert):
    try:
        from copilot_masking import mask_doc
        from copilot_config import get_masking_mode
        return mask_doc(alert, get_masking_mode(session_key))
    except Exception:
        # Fail closed: an external channel must never get the raw alert.
        import logging
        logging.getLogger(__name__).exception("alert masking failed; external notify skipped")
        return None


# --- worker (tick job) -------------------------------------------------------

def _due(kv, now):
    try:
        return kv.query(DELIVERIES_COLL, query={
            "status": {"$in": ["queued", "failed"]},
            "next_attempt_at": {"$lte": now},
        }, sort="next_attempt_at", limit=_DUE_BATCH)
    except Exception:
        return []


def _reclaim_key(job_id, exp) -> str:
    """One-shot token that serializes reclaiming a SPECIFIC expired lease
    generation. Keyed by the expiry we observed, so each expiry can be reclaimed
    exactly once, by exactly one caller."""
    return f"{job_id}#rc:{float(exp or 0):.0f}"


def _acquire_lease(kv, job_id, token, now):
    """Claim a single-holder lease on one delivery. Returns True iff THIS caller
    won it. Backed by kv.insert_if_absent — the one CAS-like primitive KV gives us
    (a unique-_key insert that fails with 409 if the key exists), the same one
    enqueue() already trusts to serialize SHC tick races.

    The expired-lease reclaim path used to be `delete(); insert_if_absent()`,
    which is NOT atomic and let two members both win:

        M1 delete -> M1 insert (True, M1 holds)
        M2 delete (removes M1's fresh lease!) -> M2 insert (True, M2 holds)

    Both then deliver -> the SOC gets the alert twice. Fixed by making the
    reclaim itself contended: whoever wins insert_if_absent on the
    generation-scoped reclaim key is the only one allowed to do the
    delete+reinsert. The loser returns False and retries next tick.
    """
    doc = {"_key": job_id, "token": token, "exp": now + _LEASE_TTL}
    try:
        if kv.insert_if_absent(LEASES_COLL, job_id, doc):
            return True
        held = kv.get(LEASES_COLL, job_id)
        if not held:
            # Vanished between our insert attempt and the read — just try again.
            return bool(kv.insert_if_absent(LEASES_COLL, job_id, doc))
        exp = float(held.get("exp", 0) or 0)
        if exp > now:
            return False                             # a live holder owns it
        rk = _reclaim_key(job_id, exp)
        if not kv.insert_if_absent(LEASES_COLL, rk, {"_key": rk, "ts": now}):
            return False                             # another member is reclaiming
        kv.delete(LEASES_COLL, job_id)               # holder died mid-send
        return bool(kv.insert_if_absent(LEASES_COLL, job_id, doc))
    except Exception:
        return False


# Reclaim markers are deliberately NOT deleted on success: deleting one would
# re-open the same expiry generation for a slow member still holding the old
# snapshot. They're swept once they can no longer guard anything.
_RECLAIM_MARKER_TTL = _LEASE_TTL * 3


def _sweep_reclaim_markers(kv, now):
    """Drop reclaim tokens too old to be guarding any live generation."""
    try:
        rows = kv.query(LEASES_COLL, query={"ts": {"$lte": now - _RECLAIM_MARKER_TTL}}, limit=200)
    except Exception:
        return 0
    n = 0
    for r in rows:
        key = r.get("_key") or ""
        if "#rc:" not in key:
            continue
        try:
            kv.delete(LEASES_COLL, key)
            n += 1
        except Exception:
            pass
    return n


def _release_lease(kv, job_id):
    """Free the lease so a retry (failed -> backoff) can re-claim on a later tick."""
    try:
        kv.delete(LEASES_COLL, job_id)
    except Exception:
        pass


def _deliver_one(kv, session_key, job):
    import copilot_secrets
    doc_id = job["_key"]
    secret = None
    if job.get("secret_set"):
        secret = copilot_secrets.get_secret(
            session_key, job.get("secret_key") or _secret_key(job.get("target_id", ""))) or None
    try:
        body = json.loads(job.get("body") or "{}")
    except (TypeError, ValueError):
        body = {}
    # Older deliveries (queued before multi-channel) have no `endpoint` — fall
    # back to a Feishu webhook so in-flight jobs keep delivering.
    try:
        fields = json.loads(job.get("endpoint") or "")
    except (TypeError, ValueError):
        fields = {"channel": job.get("channel") or "feishu", "webhook_url": job.get("webhook_url")}
    # Re-read immediately before settling. `job` came from the _due query, which
    # ran before the lease was taken and before a multi-second HTTP send; writing
    # the whole stale doc back would clobber any field changed meanwhile. The
    # re-read also feeds apply_finish the CURRENT status, so its terminal-state
    # guard can see that another worker already settled this delivery.
    try:
        fresh = kv.get(DELIVERIES_COLL, doc_id) or job
    except Exception:
        fresh = job
    try:
        channels.send(fields, body, secret=secret)
        kv.upsert(DELIVERIES_COLL, doc_id, apply_finish(fresh, ok=True))
        return True
    except channels.ChannelError as e:
        kv.upsert(DELIVERIES_COLL, doc_id, apply_finish(fresh, ok=False, error=str(e), retryable=e.retryable))
    except Exception as e:
        kv.upsert(DELIVERIES_COLL, doc_id, apply_finish(fresh, ok=False, error=str(e), retryable=True))
    return False


def tick_outbox(kv, session_key):
    """TICK_JOB entry: deliver all due jobs. Concurrency-safe under SHC: each job
    is guarded by a single-holder lease (see _acquire_lease) so two members can't
    double-send the same delivery. The lease is released after each attempt, so a
    retry (failed -> backoff) re-claims on a later tick, and a holder that dies
    mid-send is reclaimed after _LEASE_TTL. Status stays queued until the attempt
    settles it (sent/failed/dead) — no load-bearing "sending" state to get stuck.
    enqueue idempotency separately prevents double-QUEUEING."""
    import secrets as _secrets
    now = time.time()
    sent = 0
    for job in _due(kv, now):
        job_id = job["_key"]
        if not _acquire_lease(kv, job_id, _secrets.token_hex(8), now):
            continue  # another SHC member owns this delivery this tick
        try:
            # Count SUCCESSES, not attempts. _deliver_one swallows delivery
            # failures by design (they become failed/dead state), so counting the
            # call made the tick heartbeat report deliveries that never landed.
            if _deliver_one(kv, session_key, job):
                sent += 1
        finally:
            _release_lease(kv, job_id)
    _sweep_reclaim_markers(kv, now)
    return sent


def list_deliveries(kv, kind=None, status=None, limit=50):
    q = {}
    if kind:
        q["kind"] = kind
    if status:
        q["status"] = status
    try:
        rows = kv.query(DELIVERIES_COLL, query=q or None, sort="-updated_at",
                        limit=max(1, min(limit, 200)))
    except Exception:
        return []
    # webhook_url / endpoint hold the bot URL, which is the credential (see _redact_target).
    return [{**{k: v for k, v in r.items() if k not in ("body", "endpoint", "webhook_url", "secret_key")}, "id": r.get("_key")}
            for r in rows]


def retry_delivery(kv, doc_id, now=None):
    """Re-queue a settled delivery (failed / dead / sent). Dead letters are the
    reason this exists — a revoked webhook or a changed SMTP password is fixed
    later, and the reports that died meanwhile should not be the customer's
    problem. queued / sending are refused: the former is already in line, the
    latter is held by a worker's lease."""
    now = time.time() if now is None else now
    doc = kv.get(DELIVERIES_COLL, doc_id)
    if not doc:
        raise CodedValueError("delivery_not_found", id=doc_id)
    if doc.get("status") in ("queued", "sending"):
        raise CodedValueError("delivery_in_flight")
    doc.update({"status": "queued", "attempts": 0, "next_attempt_at": now,
                "updated_at": now, "last_error": ""})
    doc.pop("sent_at", None)
    kv.upsert(DELIVERIES_COLL, doc_id, doc)
    return True


def demo():
    """Offline self-check: validation + backoff + state machine + config/outbox
    over a fake KV (no Splunk, no network)."""
    import sys
    import types
    # copilot_reports.PERIODS is needed by validate_periods; stub it.
    fake_reports = types.ModuleType("copilot_reports")
    fake_reports.PERIODS = {"daily": (), "weekly": (), "monthly": ()}
    fake_reports.report_language = lambda sk: "zh"  # notify_language (alert cards)
    sys.modules["copilot_reports"] = fake_reports

    assert sev_rank("high") == 3 and sev_rank("bogus") == sev_rank("high")
    assert validate_periods(["daily", "daily", "weekly"]) == ["daily", "weekly"]
    for bad in ({"name": "", "webhook_url": "https://open.feishu.cn/open-apis/bot/v2/hook/x", "periods": []},
                {"name": "n", "webhook_url": "https://evil.com/x", "periods": []}):
        try:
            validate_target_input(bad)
            assert False
        except ValueError:
            pass

    # backoff grows and is bounded
    assert _backoff_seconds(1, now=0) >= 5 and _backoff_seconds(10, now=0) <= _MAX_BACKOFF * 1.2

    # state machine: retryable fail backs off then dead-letters at max
    d = {"attempts": 0, "max_attempts": 2}
    apply_finish(d, ok=False, error="boom", retryable=True, now=100)
    assert d["status"] == "failed" and d["next_attempt_at"] > 100
    apply_finish(d, ok=False, error="boom", retryable=True, now=200)
    assert d["status"] == "dead", d  # hit max_attempts
    ok = apply_finish({"attempts": 0}, ok=True, now=5)
    assert ok["status"] == "sent" and ok["sent_at"] == 5
    nr = apply_finish({"attempts": 0, "max_attempts": 6}, ok=False, error="4xx", retryable=False)
    assert nr["status"] == "dead"  # non-retryable dead-letters immediately

    # fake KV: dict-backed with the ops notify uses
    class FakeKV:
        def __init__(self):
            self.data = {}
        def get(self, coll, key):
            return self.data.get((coll, key))
        def upsert(self, coll, key, doc):
            self.data[(coll, key)] = {**doc, "_key": key}
        def insert_if_absent(self, coll, key, doc):
            if (coll, key) in self.data:
                return False
            self.data[(coll, key)] = {**doc, "_key": key}
            return True
        def delete(self, coll, key):
            self.data.pop((coll, key), None)
        def query(self, coll, query=None, sort=None, limit=None):
            rows = [v for (c, _k), v in self.data.items() if c == coll]
            if query and "status" in query and "$in" in query["status"]:
                allowed = query["status"]["$in"]
                due = query.get("next_attempt_at", {}).get("$lte", float("inf"))
                rows = [r for r in rows if r.get("status") in allowed and r.get("next_attempt_at", 0) <= due]
            return rows

    kv = FakeKV()
    # secret stored via storage/passwords stub
    stored = {}
    fake_sec = types.ModuleType("copilot_secrets")
    fake_sec.store_secret = lambda sk, k, v: stored.__setitem__(k, v) or True
    fake_sec.get_secret = lambda sk, k: stored.get(k)
    fake_sec.delete_secret = lambda sk, k: stored.pop(k, None) or True
    sys.modules["copilot_secrets"] = fake_sec
    # _mask_alert needs the masking mode (copilot_config imports splunk.admin);
    # without this stub it fails closed and dispatch_alert enqueues nothing.
    fake_conf = types.ModuleType("copilot_config")
    fake_conf.get_masking_mode = lambda sk: "cloud"
    sys.modules["copilot_config"] = fake_conf

    cfg = upsert_target(kv, "SK", {"name": "SOC", "periods": ["daily"], "secret": "s3cr3t",
                                   "webhook_url": "https://open.feishu.cn/open-apis/bot/v2/hook/abc",
                                   "alert_severity_threshold": "medium"})
    assert cfg["targets"][0]["secret_set"] is True
    assert "secret_enc" not in cfg["targets"][0] and "secret" not in cfg["targets"][0]  # redacted
    tid = _read_config(kv)["targets"][0]["id"]
    assert stored[_secret_key(tid)] == "s3cr3t"  # secret in passwords, not KV

    # dispatch_alert: high alert meets medium threshold -> one enqueue
    n = dispatch_alert(kv, "SK", {"severity": "high", "attack_intent": "scan",
                                  "entity_field": "src_ip", "entity": "1.2.3.4"}, ref="r1")
    assert n == 1, n
    # idempotent: same ref+target enqueues nothing new
    assert dispatch_alert(kv, "SK", {"severity": "high", "entity": "1.2.3.4"}, ref="r1") == 0

    # low alert below medium threshold -> no enqueue
    assert dispatch_alert(kv, "SK", {"severity": "low", "entity": "x"}, ref="r2") == 0

    # worker delivers: monkeypatch channels.send to succeed
    sends = []
    orig_send = channels.send
    channels.send = lambda fields, body, **kw: sends.append((fields.get("webhook_url"), kw.get("secret")))
    try:
        assert tick_outbox(kv, "SK") == 1
    finally:
        channels.send = orig_send
    assert sends and sends[0][1] == "s3cr3t"  # secret fetched + passed
    delivered = list_deliveries(kv)
    assert delivered[0]["status"] == "sent" and delivered[0]["id"] == delivered[0]["_key"]
    # nothing due now
    assert tick_outbox(kv, "SK") == 0
    # retry: a sent/dead delivery goes back to queued and is due again
    assert retry_delivery(kv, delivered[0]["id"], now=1) is True
    assert kv.get(DELIVERIES_COLL, delivered[0]["id"])["status"] == "queued"
    try:
        retry_delivery(kv, delivered[0]["id"]); assert False
    except ValueError:
        pass
    channels.send = lambda fields, body, **kw: None
    try:
        assert tick_outbox(kv, "SK") == 1
    finally:
        channels.send = orig_send

    # redaction: URL never leaves, only host + set flag
    red = get_config(kv)["targets"][0]
    assert "webhook_url" not in red and red["webhook_set"] is True and red["webhook_host"] == "open.feishu.cn"
    # update with blank URL keeps the stored one
    upsert_target(kv, "SK", {"id": tid, "name": "SOC2", "periods": [], "alert_severity_threshold": "low"})
    assert _read_config(kv)["targets"][0]["webhook_url"].startswith("https://open.feishu.cn")

    # multi-channel: a Slack target enqueues a Slack-shaped body with channel meta
    upsert_target(kv, "SK", {"name": "SlackSOC", "channel": "slack",
                             "webhook_url": "https://hooks.slack.com/services/T/B/x",
                             "periods": [], "alert_severity_threshold": "low"})
    assert dispatch_alert(kv, "SK", {"severity": "critical", "entity": "9.9.9.9"}, ref="rs") == 2
    slack_job = next(j for j in kv.query(DELIVERIES_COLL) if j.get("channel") == "slack")
    assert json.loads(slack_job["endpoint"])["channel"] == "slack"
    assert "text" in json.loads(slack_job["body"])

    # global SMTP + email target: endpoint merges the smtp block, secret_key = smtp password
    save_smtp(kv, "SK", {"host": "smtp.x", "port": 465, "security": "ssl", "from_addr": "f@x",
                         "username": "u", "password": "pw"})
    assert stored[SMTP_SECRET_KEY] == "pw" and get_config(kv)["smtp"]["password_set"] is True
    assert "password" not in get_config(kv)["smtp"]
    upsert_target(kv, "SK", {"name": "Mail", "channel": "email", "recipients": ["a@x", "b@x"],
                             "periods": [], "alert_severity_threshold": "low"})
    assert dispatch_alert(kv, "SK", {"severity": "critical", "entity": "7.7.7.7"}, ref="rm") >= 1
    mail_job = next(j for j in kv.query(DELIVERIES_COLL) if j.get("channel") == "email")
    ep = json.loads(mail_job["endpoint"])
    assert ep["smtp_host"] == "smtp.x" and ep["smtp_security"] == "ssl" and ep["email_to"] == "a@x, b@x"
    assert mail_job["secret_key"] == SMTP_SECRET_KEY and mail_job["secret_set"] is True


    # lease: two SHC members contend for the same due job -> exactly one wins,
    # so exactly one send. insert_if_absent picks the winner atomically.
    lkv = FakeKV()
    jid = "alert:race:t1"
    assert _acquire_lease(lkv, jid, "tokA", now=10) is True     # first winner
    assert _acquire_lease(lkv, jid, "tokB", now=10) is False    # loser backs off
    _release_lease(lkv, jid)                                    # attempt settled
    assert _acquire_lease(lkv, jid, "tokC", now=20) is True     # released -> reclaimable
    # holder died mid-send: stale lease (exp <= now) reclaimed by the next member
    stale_now = 20 + _LEASE_TTL + 1
    assert _acquire_lease(lkv, jid, "tokD", now=stale_now) is True
    assert lkv.get(LEASES_COLL, jid)["token"] == "tokD"

    del sys.modules["copilot_reports"]
    del sys.modules["copilot_secrets"]
    print("copilot_notify self-check OK")


if __name__ == "__main__":
    demo()
