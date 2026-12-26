# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""System-key bridge: lets admin_external handlers touch the app's own KV
collections and storage/passwords secrets as splunk-system-user.

Why: the collections are locked to admin/sc_admin (metadata/default.meta) so a
plain Splunk user cannot read or forge them over /storage/collections, and
storage/passwords needs list_storage_passwords (per-entry ACLs do not lift that
on Splunk 10.4 — measured). Handlers run with the CALLER's session key, so an
analyst could reach neither. admin_external gets no system token from splunkd;
only ``[script:]`` persistent endpoints do (restmap.conf ``passSystemAuth``).

So: ``SysKeyHandler`` is a persistent endpoint with passSystemAuth that hands
its ``system_authtoken`` back — but only to a caller that proves it runs as the
splunk OS user on this host, by echoing a random secret from
$SPLUNK_HOME/var/run/rst_copilot/syskey.secret (0600). A Splunk user, whatever
their roles, cannot read that file. The endpoint is not exposed via web.conf.

``system_key(caller_key)`` is the client. Use it ONLY for the app's own KV and
secrets, AFTER the handler has authorized the caller (copilot_use via
CopilotBaseHandler, per-op _gate_op). Searches keep the caller's key, so index
access stays the user's own.
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import secrets
import tempfile
import time

try:
    from splunk.persistconn.application import PersistentServerConnectionApplication
except ImportError:  # offline tests import the client half only
    PersistentServerConnectionApplication = object

logger = logging.getLogger(__name__)

ENDPOINT = "/services/rst_copilot/syskey"
# ponytail: a fixed TTL instead of retry-on-401. System sessions idle out after
# server.conf sessionTimeout (1h default), far beyond this.
_TTL = 300
_cache = {"token": None, "at": 0.0}


def _secret_path() -> str:
    return os.path.join(os.environ["SPLUNK_HOME"], "var", "run", "rst_copilot", "syskey.secret")


def _read_secret() -> str:
    if not os.environ.get("SPLUNK_HOME"):
        return ""
    try:
        with open(_secret_path(), encoding="ascii") as f:
            return f.read().strip()
    except OSError:
        return ""


def _ensure_secret() -> str:
    """The proof secret, created 0600 on first use (temp file + rename, so a
    reader never sees a half-written file)."""
    s = _read_secret()
    if s:
        return s
    path = _secret_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))  # mkstemp = 0600
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(secrets.token_hex(32))
    os.replace(tmp, path)
    return _read_secret()


def proof_ok(given: str, expected: str) -> bool:
    return bool(given and expected) and hmac.compare_digest(given, expected)


def system_key(caller_key: str) -> str:
    """splunk-system-user token for app-owned KV / secrets; the caller's key
    when the bridge is unreachable (old behaviour: works for admins, a plain
    ACL denial for everyone else — never more access than the caller had).
    Outside splunkd (no SPLUNK_HOME: unit tests, offline tools) it is identity."""
    if not os.environ.get("SPLUNK_HOME"):
        return caller_key
    now = time.time()
    if _cache["token"] and now - _cache["at"] < _TTL:
        return _cache["token"]
    try:
        import splunk.rest as rest
        _r, body = rest.simpleRequest(
            ENDPOINT, sessionKey=caller_key, method="POST",
            postargs={"proof": _ensure_secret()}, raiseAllErrors=True)
        token = json.loads(body)["token"]
    except Exception as e:  # noqa: BLE001 — degrade to the caller's own key
        logger.warning("system key bridge unavailable, using caller key: %s", e)
        return caller_key
    _cache.update(token=token, at=now)
    return token


def _form(request: dict) -> dict:
    return {k: v for k, v in (request.get("form") or [])}


class SysKeyHandler(PersistentServerConnectionApplication):
    """[script:copilot_syskey] — see module docstring."""

    def __init__(self, _command_line=None, _command_arg=None):
        super().__init__()

    def handle(self, in_string):
        req = json.loads(in_string)
        token = req.get("system_authtoken")
        if (req.get("method") != "POST" or not token
                or not proof_ok(_form(req).get("proof", ""), _read_secret())):
            return {"payload": json.dumps({"error": "forbidden"}), "status": 403}
        return {"payload": json.dumps({"token": token}), "status": 200}
