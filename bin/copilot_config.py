# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Shared LLM config loading + secure credential storage for the copilot
REST handlers."""

import os

import splunk.admin as admin
import splunk.entity as entity

from copilot_api_errors import ApiError
from copilot_coded import CodedValueError
from copilot_llm import LLMClient
from copilot_syskey import system_key

APP_NAME = "rst_splunk_ai_copilot"

# storage/passwords username under which the LLM api_key is stored (encrypted
# at rest by Splunk). Non-secret config lives in copilot.conf [llm].
API_KEY_CRED_NAME = "copilot_llm_api_key"

CONF_FIELDS = ("provider", "base_url", "model", "timeout_seconds", "max_tokens", "temperature", "reasoning")


def get_masking_mode(session_key) -> str:
    """Effective masking mode: copilot.conf [masking] mode, already run through
    resolve_mode (RST_MASKING_MODE env lock wins; blank/invalid -> 'cloud').

    Resolving HERE, not at each call site, is deliberate: callers that forgot the
    resolve_mode() wrapper were passing a raw '' straight into mask_doc/mask_text,
    where an unknown mode masks NOTHING for IP/email/user — and they also skipped
    the admin env lock. Callers that still wrap this in resolve_mode(...,
    request_mode=...) are unaffected: resolve_mode is idempotent and the env
    check runs first either way."""
    raw = ""
    try:
        ent = entity.getEntity(
            "configs/conf-copilot", "masking",
            namespace=APP_NAME, owner="nobody", sessionKey=session_key,
        )
        raw = ent.get("mode") or ""
    except Exception:
        raw = ""
    from copilot_masking import resolve_mode
    return resolve_mode(raw)


_APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _conf_layers() -> list:
    """copilot.conf files, lowest precedence first: app default, app local,
    then $SPLUNK_HOME/etc/system/local (which outranks apps, as in Splunk)."""
    layers = [os.path.join(_APP_DIR, "default", "copilot.conf"),
              os.path.join(_APP_DIR, "local", "copilot.conf")]
    home = os.environ.get("SPLUNK_HOME")
    if home:
        layers.append(os.path.join(home, "etc", "system", "local", "copilot.conf"))
    return layers


def fresh_conf_stanza(stanza: str, strict: bool = False) -> dict:
    """copilot.conf [stanza] merged over the layers above, parsed from disk on
    every call. cli_common.getConfStanza caches per process and splunkd reuses
    pooled handler processes, so a Settings/REST edit stayed invisible until a
    restart. No session key needed (non-secret conf). {} offline / unreadable;
    ``strict`` raises instead, for callers that must fail closed."""
    out = {}
    try:
        from splunk.clilib import cli_common
        for path in _conf_layers():
            if os.path.exists(path):
                out.update(cli_common.readConfFile(path).get(stanza) or {})
    except Exception:
        if strict:
            raise
        return {}
    return out


# Whitelist used when copilot.conf can't be read: an index name nothing has, so
# every named index is refused and unscoped searches too (fail closed).
INDEX_WHITELIST_UNREADABLE = "__copilot_conf_unreadable__"


def load_index_whitelist() -> str:
    """[limits] agentic_index_whitelist, fresh per call. '' = unrestricted (the
    shipped default). A read/parse failure must not silently drop a configured
    whitelist, so it fails closed instead of returning ''."""
    try:
        return fresh_conf_stanza("limits", strict=True).get("agentic_index_whitelist", "") or ""
    except Exception as e:  # noqa: BLE001
        import logging
        logging.getLogger(__name__).warning("copilot.conf unreadable (%s); agent tools fail closed", type(e).__name__)
        return INDEX_WHITELIST_UNREADABLE


def _agentic_stanza() -> dict:
    """copilot.conf [agentic] merged (default+local), fresh per request.
    {} when absent -> callers get their defaults."""
    return fresh_conf_stanza("agentic")


def agentic_tools_enabled(feature: str = "") -> bool:
    """Master kill-switch (+ optional per-feature override) for autonomous
    tool-use. Default ON. See copilot_toolguard.resolve_tools_enabled."""
    from copilot_toolguard import resolve_tools_enabled
    return resolve_tools_enabled(_agentic_stanza(), feature)


def agentic_int(name: str, default: int) -> int:
    """Read one positive int from copilot.conf [agentic] (max_tool_calls /
    budget_seconds). Blank or garbage -> default."""
    try:
        v = int(str(_agentic_stanza().get(name) or "").strip() or default)
        return v if v > 0 else default
    except Exception:
        return default


def agentic_feature_flag(name: str, default: bool = False) -> bool:
    """Read one boolean from copilot.conf [agentic] (e.g. reflect_enabled /
    planner_enabled). Default OFF for the POC feature flags."""
    from copilot_toolguard import conf_bool
    return conf_bool(_agentic_stanza().get(name), default=default)


def get_stored_api_key(session_key, raise_on_error=False):
    """Retrieve the decrypted LLM api_key from storage/passwords, or None."""
    try:
        entities = entity.getEntities(
            ["storage", "passwords"],
            namespace=APP_NAME, owner="nobody",
            sessionKey=system_key(session_key), count=-1,
        )
    except Exception:
        if raise_on_error:
            raise
        return None
    for _, c in entities.items():
        try:
            if c["eai:acl"]["app"] == APP_NAME and c["username"] == API_KEY_CRED_NAME:
                return c["clear_password"]
        except (KeyError, TypeError):
            continue
    return None


def store_api_key(session_key, value):
    """Store (or replace) the LLM api_key in storage/passwords."""
    try:
        entity.deleteEntity(
            ["storage", "passwords"], f":{API_KEY_CRED_NAME}:",
            namespace=APP_NAME, owner="nobody", sessionKey=system_key(session_key),
        )
    except Exception:
        pass  # not present yet
    cred = entity.Entity(
        ["storage", "passwords"], API_KEY_CRED_NAME,
        contents={"password": value},
        namespace=APP_NAME, owner="nobody",
    )
    entity.setEntity(cred, sessionKey=system_key(session_key))


def save_llm_conf(session_key, fields: dict):
    """Persist non-secret LLM config to the app's local/copilot.conf [llm]."""
    ent = entity.getEntity(
        "configs/conf-copilot", "llm",
        namespace=APP_NAME, owner="nobody", sessionKey=session_key,
    )
    for k in CONF_FIELDS:
        if k in fields and fields[k] is not None and fields[k] != "":
            ent[k] = str(fields[k])
    entity.setEntity(ent, sessionKey=system_key(session_key))


def save_masking_conf(session_key, mode: str):
    """Persist masking mode to the app's local/copilot.conf [masking]."""
    ent = entity.getEntity(
        "configs/conf-copilot", "masking",
        namespace=APP_NAME, owner="nobody", sessionKey=session_key,
    )
    ent["mode"] = mode
    entity.setEntity(ent, sessionKey=system_key(session_key))


def read_settings(session_key) -> dict:
    """Return current non-secret config + whether an api_key is configured.
    Never returns the api_key plaintext."""
    try:
        ent = entity.getEntity(
            "configs/conf-copilot", "llm",
            namespace=APP_NAME, owner="nobody", sessionKey=session_key,
        )
    except Exception as e:
        raise admin.AdminManagerException(f"copilot.conf [llm] not readable: {e}")
    out = {k: (ent.get(k) or "") for k in CONF_FIELDS}
    has_stored = bool(get_stored_api_key(session_key))
    has_conf = bool(ent.get("api_key"))
    has_env = bool(os.environ.get("RST_COPILOT_LLM_API_KEY"))
    out["api_key_configured"] = "true" if (has_stored or has_conf or has_env) else "false"
    out["api_key_source"] = (
        "env" if has_env else "storage" if has_stored else "conf" if has_conf else "none"
    )
    from copilot_masking import VALID_MODES
    out["masking_mode"] = get_masking_mode(session_key)  # already resolved
    out["masking_modes"] = ",".join(VALID_MODES)
    return out


def load_llm_config(session_key, validate: bool = True) -> dict:
    try:
        ent = entity.getEntity(
            "configs/conf-copilot",
            "llm",
            namespace=APP_NAME,
            owner="nobody",
            sessionKey=session_key,
        )
    except Exception as e:
        raise admin.AdminManagerException(
            f"copilot.conf [llm] not readable: {e}. Check default/copilot.conf is shipped."
        )

    cfg = {k: ent.get(k) for k in (
        "provider", "base_url", "model", "api_key",
        "timeout_seconds", "max_tokens", "temperature", "response_language", "reasoning"
    )}

    # api_key precedence: env override > secure storage/passwords > conf value.
    env_key = os.environ.get("RST_COPILOT_LLM_API_KEY")
    if env_key:
        cfg["api_key"] = env_key
    else:
        stored = get_stored_api_key(session_key)
        if stored:
            cfg["api_key"] = stored

    if validate:
        validate_llm_config(cfg)
    return cfg


def require_saved_base_url(submitted, *saved) -> None:
    """A connection test -- or a save -- that reuses a STORED key may only
    target a saved base_url. Otherwise anyone holding the write capability (e.g.
    the delegated rst_copilot_admin role) could point "test" (or save, then let the
    next real call go) at their own host and receive the stored key in the
    Authorization header. A freshly typed key may go anywhere."""
    def norm(u):
        return (u or "").strip().rstrip("/")
    allowed = [norm(u) for u in saved if norm(u)]
    if norm(submitted) and norm(submitted) not in allowed:
        raise CodedValueError("test_url_needs_key", saved=" / ".join(allowed) or "(空)")


def validate_llm_config(cfg: dict) -> None:
    """Raise the "not configured" guidance when base_url / model / api_key is
    missing. default/copilot.conf ships base_url and model blank, so this is
    what a fresh install hits until the AI settings page is filled in. Coded
    (copilot_api_errors) so the UI shows it in the user's language."""
    if not cfg.get("base_url") or not cfg.get("model"):
        missing = " and ".join(k for k in ("base_url", "model") if not cfg.get(k))
        raise ApiError("llm_not_configured", missing=missing)
    if not cfg.get("api_key"):
        raise ApiError("llm_api_key_missing")


def make_client(cfg: dict, max_tokens: int | None = None, timeout_seconds: int | None = None) -> LLMClient:
    return LLMClient(
        base_url=cfg["base_url"],
        api_key=cfg["api_key"],
        model=cfg["model"],
        timeout_seconds=timeout_seconds or int(cfg.get("timeout_seconds", 60) or 60),
        max_tokens=max_tokens or int(cfg.get("max_tokens", 4096) or 4096),
        temperature=float(cfg.get("temperature", 0.1) or 0.1),
        reasoning=str(cfg.get("reasoning") or "off"),
    )
