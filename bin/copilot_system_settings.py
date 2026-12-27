# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""System settings (系统设置 page) — the flat key/value view over copilot.conf
that the Elastic edition's /api/settings exposes, restricted to what a Splunk App still owns:

    index_whitelist        [limits]      agentic_index_whitelist
    masking_mode           [masking]     mode
    audit.syslog_url       [audit_sinks] syslog_url
    audit.webhook_url      [audit_sinks] webhook_url
    audit.webhook_headers  storage/passwords copilot_audit_webhook_headers (never in conf)
    audit.tls_verify       [audit_sinks] tls_verify
    reports.language       [reports]     language          (scheduled archives + push cards: zh | en)
    threat_intel.*         [threat_intel] enabled / endpoint / allowed_hosts / auth_header / allow_cloud_egress
    threat_intel.api_key   storage/passwords copilot_threatintel_api_key (never in conf)

plus read-only mirrors (app.version / app.build from app.conf; masking_modes).
No Elasticsearch connection block — the Splunk connection is implicit — and no
online-update staging: "版本" is a version + release link.

the Elastic edition contract kept: read everything, write the DIFF (only keys present in the
request change), a stored secret is rendered as `<set · N chars>` and that
sentinel is never written back. Pure helpers carry no Splunk import so
`python copilot_system_settings.py` self-checks offline.
"""

from __future__ import annotations

import logging
from urllib.parse import urlparse

from copilot_syskey import system_key

logger = logging.getLogger(__name__)

APP_NAME = "rst_splunk_ai_copilot"
AUDIT_HEADERS_SECRET = "copilot_audit_webhook_headers"

# flat key -> (stanza, conf key)
KEYS = {
    "index_whitelist": ("limits", "agentic_index_whitelist"),
    "masking_mode": ("masking", "mode"),
    "audit.syslog_url": ("audit_sinks", "syslog_url"),
    "audit.webhook_url": ("audit_sinks", "webhook_url"),
    "audit.tls_verify": ("audit_sinks", "tls_verify"),
    "reports.language": ("reports", "language"),
    "threat_intel.enabled": ("threat_intel", "enabled"),
    "threat_intel.endpoint": ("threat_intel", "endpoint"),
    "threat_intel.allowed_hosts": ("threat_intel", "allowed_hosts"),
    "threat_intel.auth_header": ("threat_intel", "auth_header"),
    "threat_intel.allow_cloud_egress": ("threat_intel", "allow_cloud_egress"),
}
# flat key -> storage/passwords name. Written through copilot_secrets, never to
# conf; read back only as a sentinel.
STORED_SECRETS = {
    "threat_intel.api_key": "copilot_threatintel_api_key",
    "audit.webhook_headers": AUDIT_HEADERS_SECRET,  # may carry an Authorization header
}
_TI_KEY_BOUND = ("threat_intel.endpoint", "threat_intel.allowed_hosts", "threat_intel.auth_header")
SENTINEL_PREFIX = "<set ·"


def sentinel(value: str) -> str:
    return f"{SENTINEL_PREFIX} {len(value)} chars>"


def is_sentinel(value) -> bool:
    return isinstance(value, str) and value.startswith(SENTINEL_PREFIX)


def render(raw: dict) -> dict:
    """conf values (flat key -> str) -> wire values: secrets become sentinels."""
    out = {}
    for k in (*KEYS, *STORED_SECRETS):
        v = str(raw.get(k) or "")
        out[k] = sentinel(v) if k in STORED_SECRETS and v else v
    # splunkd's conf REST returns a stored true/false as 1/0; the wire (and
    # validate) speak true/false.
    tls = out["audit.tls_verify"].lower()
    out["audit.tls_verify"] = {"1": "true", "0": "false"}.get(tls, tls)
    return out


def _host_is_private(host: str) -> bool:
    import ipaddress
    h = (host or "").strip().lower().strip("[]")
    if h in ("localhost", "localhost.localdomain") or h.endswith(".localhost") or h.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return not ip.is_global


def _coded(code, **params):
    from copilot_coded import CodedValueError
    return CodedValueError(code, **params)


def _validate_threat_intel(k: str, v: str) -> str:
    import re
    if k in ("threat_intel.enabled", "threat_intel.allow_cloud_egress"):
        return "1" if v.lower() in ("1", "true", "yes", "on") else "0"
    if k == "threat_intel.endpoint" and v:
        p = urlparse(v)
        if p.scheme != "https" or not p.hostname or "{indicator}" not in v:
            raise _coded("threatintel_endpoint_invalid", url=v)
        if _host_is_private(p.hostname):
            raise _coded("threatintel_host_private", host=p.hostname)
    if k == "threat_intel.allowed_hosts":
        hosts = [h.strip().lower() for h in v.replace(";", ",").split(",") if h.strip()]
        for h in hosts:
            if _host_is_private(h):
                raise _coded("threatintel_host_private", host=h)
        return ",".join(hosts)
    if k == "threat_intel.auth_header" and v and not re.fullmatch(r"[A-Za-z0-9-]{1,64}", v):
        raise _coded("threatintel_auth_header_invalid", value=v)
    return v


def check_threat_intel(clean: dict, current: dict, key_stored: bool) -> None:
    """Cross-field rules on the merged (current + diff) threat-intel config.
    current = read() wire values. Raises CodedValueError."""
    from copilot_threatintel import parse_allowed_hosts
    merged = {k: clean.get(k, current.get(k, "")) for k in _TI_KEY_BOUND}
    endpoint = merged["threat_intel.endpoint"]
    if endpoint:
        hosts = parse_allowed_hosts(merged["threat_intel.allowed_hosts"])
        host = (urlparse(endpoint).hostname or "").lower()
        if host not in hosts:
            raise _coded("threatintel_host_not_allowed", host=host, hosts=", ".join(hosts))
    # A stored key must not silently follow a new destination: whoever can save
    # settings could otherwise point the endpoint at their own host and receive it.
    changed = any(k in clean and clean[k] != (current.get(k) or "") for k in _TI_KEY_BOUND)
    if changed and key_stored and "threat_intel.api_key" not in clean:
        raise _coded("threatintel_key_needed")


def check_audit_webhook(clean: dict, current: dict) -> None:
    """Same rule for the audit webhook: stored headers (often a bearer token)
    must not follow a new URL. Clearing the URL is always allowed."""
    url = clean.get("audit.webhook_url")
    if url and url != (current.get("audit.webhook_url") or "") \
            and current.get("audit.webhook_headers") and "audit.webhook_headers" not in clean:
        raise _coded("audit_webhook_headers_needed")


def validate(diff: dict) -> dict:
    """Return the cleaned diff (only known keys, sentinels dropped) or raise
    ValueError with a user-facing Chinese message."""
    out = {}
    for k, v in diff.items():
        if k not in KEYS and k not in STORED_SECRETS:
            raise _coded("settings_key_unknown", key=k)
        if is_sentinel(v):
            continue  # "keep the stored one"
        v = "" if v is None else str(v).strip()
        if k.startswith("threat_intel."):
            v = _validate_threat_intel(k, v)
        elif k == "masking_mode":
            from copilot_masking import VALID_MODES
            if v not in VALID_MODES:
                raise _coded("settings_masking_invalid", value=v, modes=", ".join(VALID_MODES))
        elif k == "audit.tls_verify":
            v = v.lower()
            if v not in ("", "true", "false"):
                raise _coded("settings_tls_verify_invalid")
        elif k == "audit.syslog_url" and v:
            p = urlparse(v)
            if p.scheme not in ("tcp", "tls") or not p.hostname:
                raise _coded("settings_syslog_url_invalid")
        elif k == "audit.webhook_url" and v:
            p = urlparse(v)
            if p.scheme != "https" or not p.hostname:
                raise _coded("settings_webhook_url_https")
        elif k == "reports.language":
            v = v.lower()
            if v not in ("zh", "en"):
                from copilot_coded import CodedValueError
                raise CodedValueError("settings_report_lang_invalid", value=v)
        elif k == "index_whitelist":
            v = ",".join(x.strip() for x in v.replace(";", ",").split(",") if x.strip())
        out[k] = v
    return out


# --- Splunk-backed I/O ---------------------------------------------------------

def _entity(session_key, conf, stanza):
    import splunk.entity as entity
    return entity.getEntity(f"configs/conf-{conf}", stanza, namespace=APP_NAME,
                            owner="nobody", sessionKey=session_key)


def migrate_audit_headers(session_key) -> None:
    """Move a plaintext [audit_sinks] webhook_headers (readable by every Splunk
    user over REST) into storage/passwords, then blank it. The conf value goes
    only once the stored copy reads back; a hand-edited conf value replaces the
    stored one. Never raises: on failure the conf value stays and stays in use."""
    import splunk.entity as entity
    import copilot_secrets
    try:
        ent = _entity(session_key, "copilot", "audit_sinks")
        plain = (ent.get("webhook_headers") or "").strip()
        if not plain:
            return
        if copilot_secrets.get_secret(session_key, AUDIT_HEADERS_SECRET) != plain:
            copilot_secrets.store_secret(session_key, AUDIT_HEADERS_SECRET, plain)
            if copilot_secrets.get_secret(session_key, AUDIT_HEADERS_SECRET) != plain:
                logger.warning("audit webhook headers not migrated: storage/passwords write failed")
                return
        ent["webhook_headers"] = ""
        entity.setEntity(ent, sessionKey=system_key(session_key))
    except Exception as e:  # noqa: BLE001
        logger.warning("audit webhook headers not migrated: %s", type(e).__name__)


def tick_migrate_audit_headers(kv, session_key):
    """copilot_tick job: do the move even if nobody opens the settings page."""
    migrate_audit_headers(session_key)


def read(session_key) -> dict:
    """Current settings in wire shape + read-only mirrors."""
    migrate_audit_headers(session_key)
    raw = {}
    cache = {}
    for k, (stanza, key) in KEYS.items():
        if stanza not in cache:
            try:
                cache[stanza] = _entity(session_key, "copilot", stanza)
            except Exception:
                cache[stanza] = {}
        raw[k] = cache[stanza].get(key) or ""
    for k, name in STORED_SECRETS.items():
        try:
            import copilot_secrets
            raw[k] = copilot_secrets.get_secret(session_key, name) or ""
        except Exception:
            raw[k] = ""
    if not raw.get("threat_intel.api_key"):  # legacy plaintext fallback in conf
        raw["threat_intel.api_key"] = cache.get("threat_intel", {}).get("api_key") or ""
    if not raw.get("audit.webhook_headers"):  # not migrated yet
        raw["audit.webhook_headers"] = cache.get("audit_sinks", {}).get("webhook_headers") or ""
    out = render(raw)
    # masking_mode as the RESOLVED value (env lock wins over conf)
    try:
        from copilot_config import get_masking_mode
        out["masking_mode"] = get_masking_mode(session_key)
    except Exception:
        pass
    from copilot_masking import VALID_MODES
    out["masking_modes"] = ",".join(VALID_MODES)
    try:
        out["app.version"] = _entity(session_key, "app", "launcher").get("version") or ""
    except Exception:
        out["app.version"] = ""
    try:
        out["app.build"] = str(_entity(session_key, "app", "install").get("build") or "")
    except Exception:
        out["app.build"] = ""
    return out


def save(session_key, diff: dict, before_write=None) -> dict:
    """Write the validated diff into local/copilot.conf, one setEntity per
    touched stanza, then return the fresh read(). ``before_write(clean)`` runs
    once every check passed, before the first write."""
    import splunk.entity as entity
    import copilot_secrets
    clean = validate(diff)
    if any(k.startswith(("threat_intel.", "audit.")) for k in clean):
        current = read(session_key)
        if any(k.startswith("threat_intel.") for k in clean):
            check_threat_intel(clean, current, bool(current.get("threat_intel.api_key")))
        check_audit_webhook(clean, current)
    if before_write:
        before_write(clean)
    for k, name in STORED_SECRETS.items():
        if k not in clean:
            continue
        if clean[k]:
            if not copilot_secrets.store_secret(session_key, name, clean[k]):
                raise RuntimeError(f"failed to store {k}")
        else:
            copilot_secrets.delete_secret(session_key, name)
    by_stanza = {}
    for k, v in clean.items():
        if k in STORED_SECRETS:
            if k == "audit.webhook_headers":  # a leftover plaintext copy would win
                by_stanza.setdefault("audit_sinks", {})["webhook_headers"] = ""
            continue
        stanza, key = KEYS[k]
        by_stanza.setdefault(stanza, {})[key] = v
    for stanza, kv in by_stanza.items():
        ent = _entity(session_key, "copilot", stanza)
        for key, v in kv.items():
            ent[key] = v
        entity.setEntity(ent, sessionKey=system_key(session_key))
    return read(session_key)


def demo():
    import sys
    import types
    fake = types.ModuleType("copilot_masking")
    fake.VALID_MODES = ("cloud", "private", "airgapped")
    sys.modules["copilot_masking"] = fake
    try:
        r = render({"index_whitelist": "a,b", "audit.webhook_headers": "Authorization:Bearer x"})
        assert r["index_whitelist"] == "a,b" and r["audit.webhook_headers"] == "<set · 22 chars>"
        assert r["masking_mode"] == ""
        assert [render({"audit.tls_verify": v})["audit.tls_verify"] for v in ("1", "0", "", "false")] \
            == ["true", "false", "", "false"]
        # sentinel is dropped, not written; whitelist normalized
        c = validate({"audit.webhook_headers": "<set · 22 chars>", "index_whitelist": " a ; b,,c "})
        assert c == {"index_whitelist": "a,b,c"}, c
        assert validate({"audit.tls_verify": "FALSE"}) == {"audit.tls_verify": "false"}
        assert validate({"reports.language": " EN "}) == {"reports.language": "en"}
        assert validate({"audit.syslog_url": "tls://h:6514"})["audit.syslog_url"] == "tls://h:6514"
        assert validate({"threat_intel.enabled": "true"}) == {"threat_intel.enabled": "1"}
        assert validate({"threat_intel.allowed_hosts": " A.com ; b.com"}) == {"threat_intel.allowed_hosts": "a.com,b.com"}
        assert validate({"threat_intel.api_key": "<set · 9 chars>"}) == {}
        assert render({"threat_intel.api_key": "abc"})["threat_intel.api_key"] == "<set · 3 chars>"
        ep = "https://api.abuseipdb.com/api/v2/check?ipAddress={indicator}"
        check_threat_intel({"threat_intel.endpoint": ep}, {}, False)
        for args in (({"threat_intel.endpoint": "https://evil.com/{indicator}"}, {}, False),
                     ({"threat_intel.endpoint": ep}, {}, True)):
            try:
                check_threat_intel(*args); assert False, args
            except ValueError:
                pass
        check_threat_intel({"threat_intel.endpoint": ep, "threat_intel.api_key": "k"}, {}, True)
        for bad in ({"threat_intel.endpoint": "http://a.com/{indicator}"},
                    {"threat_intel.endpoint": "https://a.com/x"},
                    {"threat_intel.endpoint": "https://10.0.0.5/{indicator}"},
                    {"threat_intel.allowed_hosts": "a.com,localhost"},
                    {"threat_intel.allowed_hosts": "169.254.169.254"},
                    {"threat_intel.auth_header": "X Key"},
                    {"masking_mode": "loud"}, {"audit.syslog_url": "udp://h:514"},
                    {"audit.webhook_url": "http://h/x"}, {"nope": "1"}, {"audit.tls_verify": "maybe"},
                    {"reports.language": "fr"}, {"reports.language": ""}):
            try:
                validate(bad); assert False, bad
            except ValueError:
                pass
    finally:
        del sys.modules["copilot_masking"]
    print("copilot_system_settings self-check OK")


if __name__ == "__main__":
    demo()
