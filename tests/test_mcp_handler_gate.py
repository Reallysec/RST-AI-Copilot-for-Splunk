# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""copilot_mcp: with the mcp_server entitlement gone, turning the server off and
revoking tokens still work; issuing a token or turning it on does not (audit #5)."""
from __future__ import annotations

import json

import pytest

import copilot_mcp_handler as H
from copilot_api_errors import ApiError


def _handler(monkeypatch, args, *, licensed):
    calls = []

    def require_feature(self, f):
        if not licensed:
            raise ApiError("feature_sealed", feature="MCP", feature_id=f)

    monkeypatch.setattr(H.CopilotMcpHandler, "_require_feature", require_feature, raising=False)
    monkeypatch.setattr(H.CopilotMcpHandler, "_require_capability", lambda self, c: None, raising=False)
    monkeypatch.setattr(H.CopilotMcpHandler, "_save", lambda self, sk: calls.append("save"))
    monkeypatch.setattr(H.CopilotMcpHandler, "_status", lambda self, sk: {})
    monkeypatch.setattr(H.CopilotMcpHandler, "_emit", lambda self, conf, st, **kw: None)
    monkeypatch.setattr(H, "KVStore", lambda sk: object())
    monkeypatch.setattr(H.core, "revoke_token", lambda kv, tid: calls.append("revoke") or True)
    h = H.CopilotMcpHandler.__new__(H.CopilotMcpHandler)
    h.getSessionKey = lambda: "sk"
    h.userName = "admin"
    h.callerArgs = type("A", (), {"data": {k: [v] for k, v in args.items()}})()
    return h, calls


def _code(exc) -> str:
    return json.loads(str(exc))["code"]


def test_turning_off_works_without_entitlement(monkeypatch):
    h, calls = _handler(monkeypatch, {"op": "save", "enabled": "0"}, licensed=False)
    h.handleCreate({})
    assert calls == ["save"]


def test_turning_on_needs_entitlement(monkeypatch):
    h, calls = _handler(monkeypatch, {"op": "save", "enabled": "1"}, licensed=False)
    with pytest.raises(ApiError) as ei:
        h.handleCreate({})
    assert _code(ei.value) == "feature_sealed" and calls == []


def test_issue_token_needs_entitlement(monkeypatch):
    h, _ = _handler(monkeypatch, {"op": "issue_token", "role": "viewer"}, licensed=False)
    with pytest.raises(ApiError):
        h.handleCreate({})


def test_revoke_works_without_entitlement(monkeypatch):
    h, calls = _handler(monkeypatch, {"op": "revoke_token", "id": "t1"}, licensed=False)
    h.handleCreate({})
    assert calls == ["revoke"]
