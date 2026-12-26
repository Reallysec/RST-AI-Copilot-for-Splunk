# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""MCP server core: tokens, role gating, KV persistence shape.

The FastMCP / uvicorn wiring only exists in the container (vendored mcp);
everything here runs without it. The bearer middleware is exercised through a
minimal fake so the 401 / caller-binding contract is pinned too.
"""
from __future__ import annotations

import os
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(_ROOT, "bin"), os.path.join(_ROOT, "bin", "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import copilot_mcp_tools as core  # noqa: E402


class FakeKV:
    def __init__(self):
        self.docs = {}

    def query(self, coll, query=None, limit=200, **_):
        return [d for d in self.docs.values() if all(d.get(k) == v for k, v in (query or {}).items())][:limit]

    def get(self, coll, key):
        return self.docs.get(key)

    def upsert(self, coll, key, doc):
        self.docs[key] = dict(doc)


def test_mint_verify_revoke_roundtrip():
    kv = FakeKV()
    plain, doc = core.mint_token("ci-bot", "analyst", "admin", core.ROLE_CAPS["admin"])
    core.save_token(kv, doc)
    stored = core.list_tokens(kv)
    assert len(stored) == 1 and stored[0]["kind"] == core.TOKEN_KIND and stored[0]["hash"] != plain
    assert core.verify_token(plain, stored)["id"] == doc["id"]
    assert core.verify_token("rsk_" + "0" * 48, stored) is None
    assert core.verify_token("", stored) is None
    assert core.revoke_token(kv, doc["id"]) and not core.revoke_token(kv, "nope")
    assert core.verify_token(plain, core.list_tokens(kv)) is None


def test_issuer_cannot_escalate():
    with pytest.raises(ValueError):
        core.mint_token("x", "admin", "analyst", core.ROLE_CAPS["analyst"])
    plain, doc = core.mint_token("x", "bogus-role", "admin", core.ROLE_CAPS["admin"])
    assert doc["role"] == "viewer"


@pytest.mark.parametrize("role,tool,ok", [
    ("viewer", "run_spl", True),
    ("viewer", "generate_spl", True),
    ("viewer", "investigate_alert", False),
    ("viewer", "triage_alerts", False),
    ("analyst", "investigate_alert", True),
    ("analyst", "unknown_tool", False),
    ("admin", "unknown_tool", True),
])
def test_tool_caps(role, tool, ok):
    caller = core.caller_from_doc({"id": "t1", "name": "n", "role": role, "issuer": "admin"})
    if ok:
        assert core.require(tool, caller) is caller
    else:
        with pytest.raises(core.Forbidden):
            core.require(tool, caller)


def test_unauthenticated_and_public_shape():
    with pytest.raises(core.Forbidden):
        core.require("list_indexes", None)
    _, doc = core.mint_token("n", "viewer", "admin", core.ROLE_CAPS["admin"])
    assert set(core.public_token(doc)) == {"id", "name", "role", "issuer", "created_at", "last_used_at", "calls", "revoked"}
    assert core.caller_from_doc(doc).user == "mcp:admin:n"


def test_touch_token_counts_calls():
    kv = FakeKV()
    _, doc = core.mint_token("n", "viewer", "admin", core.ROLE_CAPS["admin"])
    core.save_token(kv, doc)
    core.touch_token(kv, doc)
    core.touch_token(kv, doc)
    assert core.list_tokens(kv)[0]["calls"] == 2


def test_a_call_in_flight_does_not_undo_a_revoke():
    kv = FakeKV()
    plain, doc = core.mint_token("a", "viewer", "admin", core.ROLE_CAPS["admin"])
    core.save_token(kv, doc)
    in_flight = core.verify_token(plain, core.list_tokens(kv))
    assert core.revoke_token(kv, doc["id"])
    core.touch_token(kv, in_flight)
    assert core.verify_token(plain, core.list_tokens(kv)) is None


def test_list_tokens_ignores_rows_other_users_wrote():
    """Audit 2026-12: 200 state rows of kind mcp_tokens crowded the real tokens out."""
    kv = FakeKV()
    _plain, doc = core.mint_token("ci", "viewer", "admin", core.ROLE_CAPS["admin"])
    core.save_token(kv, doc)
    kv.upsert(core.STATE_COLLECTION, "x", {"user": "viewer1", "kind": core.TOKEN_KIND, "key": "x", "value": "1"})
    assert [d["id"] for d in core.list_tokens(kv)] == [doc["id"]]


def test_demo():
    core.demo()
