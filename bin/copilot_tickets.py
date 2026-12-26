# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Ticketing hand-off — open a ServiceNow incident or a Jira issue from an
investigation / incident report and remember the link (KV `copilot_tickets`).

This module is the core part: config validation, the redacted settings shape,
the error type and the list of tickets already opened. Opening a ticket and
testing the connection (request shapes, markdown → ADF / wiki, the HTTP call)
are Enterprise, in ee/tickets.py.

Config lives in the notify config doc under `tickets` (provider / base_url /
username / project_key / issue_type / token_set); the API token is in
storage/passwords under TOKEN_KEY, never in KV. Egress policy is copilot.conf
[tickets]: `enabled` kill-switch, `allowed_hosts` suffix allow-list (blank =
the two SaaS domains), `timeout_seconds`.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse
from copilot_coded import MESSAGES, CodedValueError

PROVIDERS = ("servicenow", "jira")
TOKEN_KEY = "tickets_api_token"
COLL = "copilot_tickets"

# Suffix allow-list per provider when [tickets] allowed_hosts is blank. On-prem
# ServiceNow / Jira Data Center live on customer domains: the admin lists them.
_DEFAULT_HOSTS = {"servicenow": (".service-now.com",), "jira": (".atlassian.net",)}

class TicketError(RuntimeError):
    """create/test failure. `code` maps onto copilot_api_errors; the optional
    `reason_code` (+ params) is the specific cause, rendered into the outer
    message's {reason} — the UI translates it via api_params()."""

    def __init__(self, code, reason_code=None, **reason_params):
        self.code = code
        self.reason_code = reason_code
        self.reason_params = {k: v for k, v in reason_params.items() if v is not None}
        self.reason = MESSAGES[reason_code].format(**self.reason_params) if reason_code else ""
        super().__init__(self.reason or code)

    def api_params(self) -> dict:
        """kwargs for ApiError(self.code, **...): zh reason + the code to translate it."""
        if not self.reason_code:
            return {"reason": self.reason}
        return {"reason": self.reason, "reason_code": self.reason_code, "reason_params": self.reason_params}


# --- config --------------------------------------------------------------------

def parse_allowed_hosts(raw, provider) -> tuple:
    hosts = tuple(h.strip().lower() for h in (raw or "").split(",") if h.strip())
    return hosts or _DEFAULT_HOSTS.get(provider, ())


def validate_config(cfg, allowed_hosts_raw="") -> dict:
    """Normalize + validate the operator-editable block. Raises ValueError."""
    provider = str(cfg.get("provider") or "").strip().lower()
    if provider not in PROVIDERS:
        raise CodedValueError("ticket_provider_invalid", provider=provider or "(空)", choices=", ".join(PROVIDERS))
    base = str(cfg.get("base_url") or "").strip().rstrip("/")
    p = urlparse(base)
    if p.scheme != "https" or not p.hostname:
        raise CodedValueError("ticket_base_url_https")
    host = p.hostname.lower()
    allowed = parse_allowed_hosts(allowed_hosts_raw, provider)
    if not any(host == a.lstrip(".") or host.endswith(a if a.startswith(".") else "." + a) for a in allowed):
        raise CodedValueError("ticket_host_not_allowed", host=host)
    username = str(cfg.get("username") or "").strip()
    # Jira Data Center authenticates with a bare Personal Access Token (Bearer),
    # so only there may the username be blank. Cloud and ServiceNow need Basic.
    if not username and not (provider == "jira" and not jira_cloud(base)):
        raise CodedValueError("ticket_username_required")
    out = {"provider": provider, "base_url": base, "username": username}
    if provider == "jira":
        key = str(cfg.get("project_key") or "").strip().upper()
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,19}", key):
            raise CodedValueError("ticket_project_key_invalid")
        out["project_key"] = key
        out["issue_type"] = str(cfg.get("issue_type") or "Task").strip() or "Task"
    else:
        table = str(cfg.get("table") or "incident").strip() or "incident"
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,79}", table):  # it goes into the URL path
            raise CodedValueError("ticket_table_invalid")
        out["table"] = table
    return out


def _jira_gateway(base_url) -> bool:
    """Jira Cloud through the API gateway: https://api.atlassian.com/ex/jira/{cloudId}."""
    p = urlparse(base_url)
    return (p.hostname or "").lower() == "api.atlassian.com" and p.path.startswith("/ex/jira/")


def jira_cloud(base_url) -> bool:
    """Jira Cloud (*.atlassian.net or the api.atlassian.com gateway) speaks
    REST v3 + ADF; Server / Data Center only has v2 (wiki-markup description)."""
    return (urlparse(base_url).hostname or "").lower().endswith(".atlassian.net") or _jira_gateway(base_url)


def redact(cfg) -> dict:
    """Wire shape for the settings page: no token, only whether one is stored."""
    cfg = cfg or {}
    out = {k: cfg.get(k) for k in ("provider", "base_url", "username", "project_key", "issue_type", "table")
           if cfg.get(k) not in (None, "")}
    out["token_set"] = bool(cfg.get("token_set"))
    return out


def conf() -> dict:
    """copilot.conf [tickets] merged (default+local); {} offline."""
    try:
        from splunk.clilib import cli_common
        return cli_common.getConfStanza("copilot", "tickets") or {}
    except Exception:
        return {}


def list_for(kv, ref, limit=20) -> list:
    if not ref:
        return []
    try:
        rows = kv.query(COLL, query={"ref": ref}, sort="created_at:-1", limit=limit)
    except Exception:
        return []
    return [{k: r.get(k) for k in ("_key", "provider", "kind", "ref", "title", "severity", "user",
                                   "created_at", "id", "key", "url")} for r in rows]
