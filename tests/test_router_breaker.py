# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Router circuit-breaker state machine (engine-agnostic; fakes the client)."""

import pytest

import copilot_bootstrap
import copilot_config
import copilot_providers
import copilot_router
from copilot_llm import LLMError

_PRIMARY = {"_provider_id": "primary", "base_url": "u", "model": "m", "api_key": "k"}


@pytest.fixture(autouse=True)
def reset_breaker(monkeypatch):
    copilot_router._breakers.clear()  # per-provider breaker registry (pid -> state)
    # Force the requests path (skip agentic) so we exercise the breaker directly.
    # _try_one lazy-imports copilot_bootstrap, so patch the module attribute.
    monkeypatch.setattr(copilot_bootstrap, "agentic_available", lambda: False)
    # Single-provider: sidestep the conf read so we test the breaker, not splunkd.
    monkeypatch.setattr(copilot_providers, "resolve_providers", lambda *a, **k: [dict(_PRIMARY)])
    yield
    copilot_router._breakers.clear()


class FakeClient:
    def __init__(self, behavior):
        self.behavior = behavior  # callable() -> result or raises
        self.calls = 0
        self.last_usage = None

    def chat_json(self, system, user):
        self.calls += 1
        return self.behavior()


def install_client(monkeypatch, behavior):
    fc = FakeClient(behavior)
    # _try_one does `from copilot_config import make_client`, so patch it there.
    monkeypatch.setattr(copilot_config, "make_client", lambda *a, **k: fc)
    return fc


def _raise_server():
    raise LLMError("HTTP 503", category="server", retryable=True)


def call():
    return copilot_router.chat_json("sk", "sys", "user", cfg={})


class TestBreakerOpens:
    def test_opens_after_threshold(self, monkeypatch):
        fc = install_client(monkeypatch, _raise_server)
        # 3 real failures, each surfaces the underlying server error
        for _ in range(3):
            with pytest.raises(LLMError) as ei:
                call()
            assert ei.value.category == "server"
        assert fc.calls == 3
        # 4th call must fast-fail from the open breaker without hitting the client
        with pytest.raises(LLMError) as ei:
            call()
        assert ei.value.category == "circuit_open"
        assert fc.calls == 3  # client was NOT called the 4th time


class TestNonOutageDoesNotTrip:
    def test_auth_errors_never_open_breaker(self, monkeypatch):
        def _raise_auth():
            raise LLMError("HTTP 401", category="auth", retryable=False)
        fc = install_client(monkeypatch, _raise_auth)
        for _ in range(6):
            with pytest.raises(LLMError) as ei:
                call()
            assert ei.value.category == "auth"  # never becomes circuit_open
        assert fc.calls == 6


class TestSuccessResets:
    def test_success_clears_failures(self, monkeypatch):
        state = {"fail": True}

        def behavior():
            if state["fail"]:
                raise LLMError("HTTP 503", category="server", retryable=True)
            return {"spl": "ok"}

        install_client(monkeypatch, behavior)
        # two failures
        for _ in range(2):
            with pytest.raises(LLMError):
                call()
        assert copilot_router._breaker("primary")["failures"] == 2
        # a success resets the counter
        state["fail"] = False
        result, engine, usage = call()
        assert result == {"spl": "ok"} and engine == "requests"
        assert copilot_router._breaker("primary")["failures"] == 0


class TestHalfOpenAfterCooldown:
    def test_probe_allowed_after_cooldown(self, monkeypatch):
        t = {"now": 1000.0}
        monkeypatch.setattr(copilot_router.time, "time", lambda: t["now"])
        state = {"fail": True}

        def behavior():
            if state["fail"]:
                raise LLMError("HTTP 503", category="server", retryable=True)
            return {"spl": "recovered"}

        fc = install_client(monkeypatch, behavior)
        for _ in range(3):
            with pytest.raises(LLMError):
                call()
        # breaker open now; within cooldown a call fast-fails
        with pytest.raises(LLMError) as ei:
            call()
        assert ei.value.category == "circuit_open"
        calls_before = fc.calls
        # advance past cooldown -> half-open probe allowed; backend now healthy
        t["now"] += copilot_router._BREAKER_COOLDOWN + 1
        state["fail"] = False
        result, _engine, _usage = call()
        assert result == {"spl": "recovered"}
        assert fc.calls == calls_before + 1
        assert copilot_router._breaker("primary")["failures"] == 0
