# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Seats: the Splunk users who can use this app.

Splunk owns users and roles, so a seat is any Splunk user whose effective
capabilities include ``copilot_use`` — every rst_copilot_* role and the admin
roles grant it (default/authorize.conf). The count is shown on the license page
and sent with the heartbeat; it is never enforced, the invoice settles it.
"""
from __future__ import annotations

import json

from copilot_syskey import system_key

CAPABILITY = 'copilot_use'


def users_with_capability(doc: dict) -> int:
    """Count entries of an ``authentication/users`` JSON listing holding CAPABILITY."""
    return sum(1 for e in doc.get('entry') or []
               if CAPABILITY in ((e.get('content') or {}).get('capabilities') or []))


def names_with_capability(session_key: str, capability: str) -> set:
    """Names (lowercase) of the Splunk users holding ``capability``. Raises when
    Splunk can't be asked."""
    import splunk.rest as rest
    _r, body = rest.simpleRequest(
        '/services/authentication/users', sessionKey=system_key(session_key),
        getargs={'output_mode': 'json', 'count': '0'}, raiseAllErrors=True)
    return {str(e.get('name') or '').lower() for e in json.loads(body).get('entry') or []
            if capability in ((e.get('content') or {}).get('capabilities') or [])}


def count(session_key: str) -> int | None:
    """Seats in use on this search head, or None when Splunk can't be asked."""
    try:
        import splunk.rest as rest
        _r, body = rest.simpleRequest(
            '/services/authentication/users', sessionKey=system_key(session_key),
            getargs={'output_mode': 'json', 'count': '0'}, raiseAllErrors=True)
        return users_with_capability(json.loads(body))
    except Exception:  # noqa: BLE001 — a count is informational, never a gate
        return None


def over(used: int | None, max_users) -> bool:
    """True when a seat cap exists and the count exceeds it (-1 / missing = unlimited)."""
    try:
        cap = int(max_users)
    except (TypeError, ValueError):
        return False
    return used is not None and cap >= 0 and used > cap
