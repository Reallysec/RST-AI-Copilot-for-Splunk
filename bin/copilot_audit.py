# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Audit sink — one structured JSON line per AI call, written to
$SPLUNK_HOME/var/log/splunk/rst_copilot_audit.log and indexed (via
default/inputs.conf) as sourcetype=copilot:audit. Metadata only: we record
who/when/which-capability/model/masking-mode/refused/latency — never the raw
sensitive input or the generated output.

Fail-safe: auditing must never break the user's request, so every path here
swallows its own errors."""

import json
import logging
import os
import time
from logging.handlers import RotatingFileHandler

_LOGGER_NAME = "rst_copilot_audit"
_logger = None
_session_key = None


def bind_session(session_key) -> None:
    """Remember the session this process serves: record() has none, and the
    webhook sink needs one to read its headers from storage/passwords."""
    global _session_key
    _session_key = session_key


def bound_session():
    return _session_key


def _get_logger():
    global _logger
    if _logger is not None:
        return _logger
    lg = logging.getLogger(_LOGGER_NAME)
    lg.setLevel(logging.INFO)
    lg.propagate = False
    if not lg.handlers:
        try:
            home = os.environ.get("SPLUNK_HOME", "/opt/splunk")
            path = os.path.join(home, "var", "log", "splunk", "rst_copilot_audit.log")
            handler = RotatingFileHandler(path, maxBytes=10 * 1024 * 1024, backupCount=5)
            handler.setFormatter(logging.Formatter("%(message)s"))
            lg.addHandler(handler)
        except Exception:
            lg.addHandler(logging.NullHandler())
    _logger = lg
    return lg


def record(operation, user, **fields):
    """Write one audit event. Never raises.

    A ``usage`` dict (LLM token usage) is expanded into prompt_tokens /
    completion_tokens / total_tokens columns so the usage dashboard can sum cost,
    plus the router's provider / served_model (who actually answered after
    failover; ``model`` stays the configured primary for compatibility).
    """
    try:
        usage = fields.pop("usage", None)
        if isinstance(usage, dict):
            for k in ("prompt_tokens", "completion_tokens", "total_tokens"):
                if usage.get(k):
                    fields[k] = usage[k]
            for k in ("provider", "served_model"):
                if usage.get(k):
                    fields.setdefault(k, usage[k])
        event = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "operation": operation,
            "user": user or "unknown",
        }
        for k, v in fields.items():
            if v is not None:
                event[k] = v
        _get_logger().info(json.dumps(event, ensure_ascii=False))
        # Optional opt-in fan-out to syslog / webhook sinks (best-effort; the
        # local log above is the canonical always-on destination). Enterprise:
        # without ee/ there are no sinks.
        try:
            from ee_loader import load_ee
            sinks = load_ee("audit_sinks")
            if sinks is not None:
                sinks.fan_out(event)
        except Exception:
            pass
    except Exception:
        pass
