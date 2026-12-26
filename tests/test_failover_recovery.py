# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Durable health breaker end to end through the router, on a fake clock:
3 outages (the last a hung provider) -> down; skipped while down; once
down_until passes the next request retries the primary and success clears it."""

import sys
import types

import pytest

import copilot_bootstrap
import copilot_kvstore
import copilot_providers
import copilot_router
from copilot_llm import LLMError


class FakeKV:
    def __init__(self):
        self.docs = {}

    def query(self, collection, limit=200, **k):
        return [dict(d) for d in self.docs.values()]

    def get(self, collection, key):
        d = self.docs.get(key)
        return dict(d) if d else None

    def upsert(self, collection, key, doc):
        self.docs[key] = dict(doc)


@pytest.fixture
def sim(monkeypatch):
    clock = {"t": 1_000_000.0}
    monkeypatch.setattr(copilot_router.time, "time", lambda: clock["t"])
    monkeypatch.setattr(copilot_providers.time, "time", lambda: clock["t"])
    kv = FakeKV()
    monkeypatch.setattr(copilot_kvstore, "KVStore", lambda sk: kv)
    gate = types.ModuleType("ee.licensing")
    gate.entitled = lambda sk, feature: True
    monkeypatch.setitem(sys.modules, "ee.licensing", gate)
    monkeypatch.setattr(copilot_bootstrap, "agentic_available", lambda: False)
    monkeypatch.setattr(copilot_providers, "resolve_providers",
                        lambda *a, **k: [{"_provider_id": "primary"}, {"_provider_id": "fb"}])
    mode = {"primary": "ok"}
    calls = []

    def fake_try(sk, system, user, pcfg, *a, **k):
        pid = pcfg["_provider_id"]
        calls.append(pid)
        m = mode.get(pid, "ok")
        if m == "hang":
            clock["t"] += 8
            err = LLMError("timed out", category="timeout", retryable=True)
            err.provider_hung = True
            raise err
        if m != "ok":
            raise LLMError(m, category=m, retryable=True)
        return {"by": pid}, "requests", None

    monkeypatch.setattr(copilot_router, "_try_one", fake_try)
    copilot_router._breakers.clear()
    yield clock, kv, mode, calls
    copilot_router._breakers.clear()


def call():
    return copilot_router.chat_json("sk", "s", "u", {})[0]["by"]


@pytest.mark.needs_ee
def test_down_skip_then_half_open_recovery(sim):
    clock, kv, mode, calls = sim
    for m in ("server", "rate_limit", "hang"):
        mode["primary"] = m
        assert call() == "fb"
        clock["t"] += 2
    h = copilot_providers._health_view(kv.docs["primary"])
    assert h["down"] and h["consec_failures"] == 3

    mode["primary"] = "ok"
    calls.clear()
    assert call() == "fb" and calls == ["fb"]  # skipped while down
    assert kv.docs["primary"]["down_until"] == h["down_until"]  # a skip never re-arms

    clock["t"] = h["down_until"] + 5
    calls.clear()
    assert call() == "primary" and calls == ["primary"]  # half-open retry
    h = copilot_providers._health_view(kv.docs["primary"])
    assert not h["down"] and h["consec_failures"] == 0
