# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""MCP access layer (splunk-free): bearer tokens, caller capabilities and the
tool→capability table. It stays in the core so a token can always be listed
and revoked, whatever the edition or license.

The server (ee/mcp_server.py, FastMCP + uvicorn) and the tool bodies
(ee/mcp_tools.py) are Enterprise.

Security boundary: every call carries a bearer token minted by
an admin in the settings page; the token pins a role tier (viewer / analyst /
admin) and the issuing Splunk user. Read tools run as splunk-system-user but
through the SAME `bin/tools.py` guards the agent uses (read-only command
filter, `[limits] agentic_index_whitelist`, masking mode). LLM tools re-use
the handlers' license gate, per-user rate limit and audit (`via=mcp`).
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
import sys
import time
from contextvars import ContextVar
from dataclasses import dataclass, field

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))

logger = logging.getLogger("copilot_mcp")

STATE_COLLECTION = "copilot_state"
TOKEN_KIND = "mcp_tokens"
USAGE_KIND = "mcp_token_usage"
TOKEN_PREFIX = "rsk_"
ROLES = ("viewer", "analyst", "admin")
CAP_USE, CAP_WRITE, CAP_ADMIN = "copilot_use", "copilot_write", "copilot_admin"
ROLE_CAPS = {
    "viewer": {CAP_USE},
    "analyst": {CAP_USE, CAP_WRITE},
    "admin": {CAP_USE, CAP_WRITE, CAP_ADMIN},
}

# tool name -> capability it needs. Read tools = viewer; anything that spends
# an LLM call on the customer's data = analyst (same tiers as the handlers).
TOOL_CAPS = {
    "list_indexes": CAP_USE,
    "list_sourcetypes": CAP_USE,
    "get_fields": CAP_USE,
    "run_spl": CAP_USE,
    "search_kb": CAP_USE,
    "lookup_asset": CAP_USE,
    "threat_intel": CAP_USE,
    "generate_spl": CAP_USE,
    "explain_event": CAP_USE,
    "investigate_alert": CAP_WRITE,
    "triage_alerts": CAP_WRITE,
}


# ---------------------------------------------------------------- tokens ----
def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def mint_token(name: str, role: str, issuer: str, issuer_caps: set) -> tuple[str, dict]:
    """Return (plaintext, doc). Plaintext is shown once; only the hash is stored.
    A token can never carry more than its issuer holds."""
    role = role if role in ROLES else "viewer"
    if not ROLE_CAPS[role] <= set(issuer_caps):
        raise ValueError(f"issuer lacks capabilities for role {role}")
    plain = TOKEN_PREFIX + secrets.token_hex(24)
    tid = secrets.token_hex(6)
    doc = {
        "id": tid, "name": (name or "").strip()[:64] or tid, "role": role,
        "issuer": issuer, "hash": _hash(plain), "created_at": time.time(),
        "last_used_at": 0.0, "calls": 0, "revoked": False,
    }
    return plain, doc


def verify_token(plain: str, docs: list[dict]) -> dict | None:
    """Constant-time match of a presented token against stored hashes."""
    if not plain or not plain.startswith(TOKEN_PREFIX):
        return None
    h = _hash(plain)
    for d in docs:
        if not d.get("revoked") and hmac.compare_digest(h, str(d.get("hash", ""))):
            return d
    return None


def public_token(doc: dict) -> dict:
    """What the settings page may see (never the hash)."""
    return {k: doc.get(k) for k in ("id", "name", "role", "issuer", "created_at", "last_used_at", "calls", "revoked")}


# KV persistence — the docs live in copilot_state so no new collection is
# needed; `kind` keeps them out of the per-user state listings.
def _key(tid: str) -> str:
    return f"mcp_token:{tid}"


def _clean(doc: dict) -> dict:
    """KV rejects its own reserved fields (_user, _key…) on write; strip them."""
    return {k: v for k, v in doc.items() if not k.startswith("_")}


def list_tokens(kv) -> list[dict]:
    docs = kv.query(STATE_COLLECTION, query={"kind": TOKEN_KIND, "user": "nobody"}, limit=200)
    usage = {u.get("key"): u for u in kv.query(STATE_COLLECTION, query={"kind": USAGE_KIND, "user": "nobody"},
                                              limit=200)}
    return [{**d, **{k: usage[d["id"]][k] for k in ("last_used_at", "calls")}} if d.get("id") in usage else d
            for d in docs]


def save_token(kv, doc: dict) -> None:
    kv.upsert(STATE_COLLECTION, _key(doc["id"]), {**doc, "kind": TOKEN_KIND, "user": "nobody", "key": doc["id"]})


def revoke_token(kv, tid: str) -> bool:
    doc = kv.get(STATE_COLLECTION, _key(tid))
    if not doc:
        return False
    doc["revoked"] = True
    kv.upsert(STATE_COLLECTION, _key(tid), _clean(doc))
    return True


def touch_token(kv, doc: dict) -> None:
    """Count a call. In a row of its own: this runs after the call, and writing
    the token's row back would undo a revoke made while the call was running."""
    try:
        doc["last_used_at"] = time.time()
        doc["calls"] = int(doc.get("calls") or 0) + 1
        kv.upsert(STATE_COLLECTION, f"mcp_token_usage:{doc['id']}",
                  {"kind": USAGE_KIND, "user": "nobody", "key": doc["id"],
                   "last_used_at": doc["last_used_at"], "calls": doc["calls"]})
    except Exception as e:  # noqa: BLE001 — bookkeeping never fails a call
        logger.warning("touch_token skipped: %s", e)


# ---------------------------------------------------------------- caller ----
@dataclass
class Caller:
    token_id: str
    name: str
    role: str
    user: str
    caps: set = field(default_factory=set)


CALLER: ContextVar[Caller | None] = ContextVar("mcp_caller", default=None)


class Forbidden(Exception):
    pass


def require(tool: str, caller: Caller | None) -> Caller:
    if caller is None:
        raise Forbidden("unauthenticated")
    need = TOOL_CAPS.get(tool, CAP_ADMIN)
    if need not in caller.caps:
        raise Forbidden(f"{tool} needs {need}; token role is {caller.role}")
    return caller


def caller_from_doc(doc: dict) -> Caller:
    role = doc.get("role") if doc.get("role") in ROLES else "viewer"
    return Caller(token_id=doc["id"], name=doc.get("name", ""), role=role,
                  user=f"mcp:{doc.get('issuer', 'unknown')}:{doc.get('name', doc['id'])}",
                  caps=set(ROLE_CAPS[role]))


def demo() -> None:
    caps = ROLE_CAPS["admin"]
    plain, doc = mint_token("ci", "analyst", "admin", caps)
    assert plain.startswith(TOKEN_PREFIX) and doc["hash"] != plain
    assert verify_token(plain, [doc]) is doc
    assert verify_token(plain + "x", [doc]) is None
    assert verify_token(plain, [{**doc, "revoked": True}]) is None
    c = caller_from_doc(doc)
    assert require("run_spl", c) is c and require("investigate_alert", c) is c
    try:
        require("investigate_alert", caller_from_doc({**doc, "role": "viewer"}))
        raise AssertionError("viewer must not investigate")
    except Forbidden:
        pass
    try:
        mint_token("x", "admin", "analyst", ROLE_CAPS["analyst"])
        raise AssertionError("analyst must not mint admin tokens")
    except ValueError:
        pass
    assert "hash" not in public_token(doc)
    print("copilot_mcp_tools demo ok")


if __name__ == "__main__":
    demo()
