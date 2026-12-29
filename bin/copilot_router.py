# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""LLM engine router with multi-provider failover.

Two orthogonal choices happen per call:
  * ENGINE  — the official splunklib.ai Agent (when the vendored stack is present:
    Python 3.13 + bin/lib) is preferred, else the requests-based client. Both
    return the same parsed-JSON dict contract.
  * PROVIDER — copilot.conf [llm] is the primary provider; [llm_provider:*]
    stanzas add failover targets. resolve_providers() hands us the ordered list
    (primary first, then enabled extras by priority). Trying them in turn is
    Enterprise (ee/llm_failover.py, `llm_failover`); without it the primary
    answers alone. The engine choice is re-applied per provider.

Returns (result_dict, engine_name, usage) so callers can audit which engine ran.
When no extra providers are configured the list is just [primary], so behavior is
identical to the old single-provider path.

Two failure guards, different scopes:
  * per-provider in-process breaker (below) — fast-fails after N consecutive
    outages within one pooled handler process (or the long-lived tick).
  * durable KV health (copilot_providers.copilot_llm_health) — remembers a
    provider that failed in a request served by a DIFFERENT process. Consulted
    only in multi-provider mode to keep the single-provider path zero-overhead.

Handler process model (measured — scripts/probe_handler_concurrency.py; the
detail lives in copilot_ratelimit.py): splunkd pools persistent handler
processes, one request at a time each, reusing idle ones. So the in-process
breaker does NOT reset per request — it accumulates across every request that
lands on the same process, which is better than this file used to claim. It is
still per-process, which is why the durable KV layer exists: a provider that
died on process A is unknown to process B until KV says so.
"""

import logging
import os
import sys
import time

from copilot_llm import CodedLLMError, LLMError  # requests-only, no splunk import

logger = logging.getLogger(__name__)

# --- Per-provider circuit breaker (in-process) -----------------------------
# When a backend (or the network to it) is down, every analyst's query otherwise
# burns a full timeout before failing. After N consecutive backend failures we
# "open" that provider's breaker and fast-fail for a short cooldown. Keyed per
# provider id so one dead failover target doesn't fast-fail the healthy primary.
_BREAKER_THRESHOLD = 3
_BREAKER_COOLDOWN = 30.0  # seconds open before a single probe is let through
_breakers: dict[str, dict] = {}  # provider_id -> {"failures": int, "opened_at": float}

# Only these categories signal "the backend is unhealthy". Deterministic errors
# (auth/bad_json/config) should NOT trip the breaker or fail over — retrying/
# switching won't help and they're the operator's problem, not an outage.
_OUTAGE_CATEGORIES = frozenset({"timeout", "transport", "server", "rate_limit"})


# The caller's system prompt describes the tools; the requests engine has none.
# Without this a real model answered with raw tool-call markup, which is not JSON,
# so the fallback failed as well.
NO_TOOLS_NOTE = """

【工具现已不可用】上文提到的工具这次都不能调用。不要输出任何工具调用，直接依据已给出的材料，按要求的 JSON 格式作答；证据不足就如实说明。"""


def _one_line(e: BaseException) -> str:
    """The error, plus the root cause and where it was raised when it wraps one."""
    root, seen = e, {id(e)}
    while True:
        group = getattr(root, "exceptions", None)  # anyio wraps errors in an ExceptionGroup
        inner = (group[0] if group else None) or root.__cause__ or (
            None if root.__suppress_context__ else root.__context__)
        if inner is None or id(inner) in seen:
            break
        root = inner
        seen.add(id(root))
    tb, where = root.__traceback__, ""
    while tb is not None:
        where = f" at {os.path.basename(tb.tb_frame.f_code.co_filename)}:{tb.tb_lineno}"
        tb = tb.tb_next
    cause = "" if root is e else f" (caused by {type(root).__name__}: {str(root)[:200]})"
    return " ".join(f"{type(e).__name__}: {str(e)[:300]}{cause}{where}".split())


def _breaker(pid: str) -> dict:
    return _breakers.setdefault(pid, {"failures": 0, "opened_at": 0.0})


def _breaker_open(pid: str) -> bool:
    b = _breaker(pid)
    if b["failures"] < _BREAKER_THRESHOLD:
        return False
    if (time.time() - b["opened_at"]) >= _BREAKER_COOLDOWN:
        # Cooldown elapsed → half-open: allow a single probe through.
        b["failures"] = _BREAKER_THRESHOLD - 1
        return False
    return True


def _record_success(pid: str):
    b = _breaker(pid)
    b["failures"] = 0
    b["opened_at"] = 0.0


def _record_failure(pid: str, err):
    if getattr(err, "category", "server") not in _OUTAGE_CATEGORIES:
        return
    b = _breaker(pid)
    b["failures"] += 1
    if b["failures"] >= _BREAKER_THRESHOLD:
        b["opened_at"] = time.time()


def _try_one(session_key, system, user, cfg, max_tokens, timeout_seconds, tools, mask_mode, user_name=None,
             can_fail_over=False, trace_out=None, fallback_user=None, anchor=None):
    """One provider attempt: preferred engine (agentic) then requests fallback,
    both driven by this provider's cfg (base_url/model/api_key). Raises LLMError
    when the requests path fails so the caller can fail over. With
    ``can_fail_over`` a hung provider (a model call hit [llm] timeout_seconds)
    is raised as-is: another requests try on it would double the wait before
    failover (measured 2026-10-08: ~129s on a hung primary). An agentic
    whole-turn budget timeout still gets the one-shot requests fallback."""
    import copilot_bootstrap
    from copilot_config import agentic_int, make_client
    agentic_spent_budget = False
    if copilot_bootstrap.agentic_available():
        t0 = time.monotonic()
        try:
            import copilot_agent
            result = copilot_agent.agentic_chat_json(
                session_key, system, user, cfg,
                max_tokens=max_tokens, timeout_seconds=timeout_seconds, tools=tools,
                mask_mode=mask_mode, user_name=user_name, trace_out=trace_out, anchor=anchor,
            )
            # splunklib.ai doesn't surface token usage; None is honest here.
            return result, "agentic", None
        except Exception as e:
            if can_fail_over and getattr(e, "provider_hung", False):
                logger.warning("agentic path: provider %s hung (%s), failing over",
                               cfg.get("_provider_id", "primary"), e)
                raise
            # One line: splunkd files every stderr line as an ERROR, so tracebacks
            # from a rate-limited provider turned the platform check-up red.
            logger.warning("agentic path failed, falling back to requests: %s", _one_line(e))
            logger.debug("agentic path traceback", exc_info=True)
            timed_out = isinstance(e, LLMError) and e.category == "timeout"
            # A slow model that fails late (e.g. invalid JSON after ~2 min of
            # reasoning) has burned the budget as surely as a timeout has.
            # ponytail: 150 mirrors copilot_agent.AGENTIC_DEFAULT_TIMEOUT; not
            # imported so a failed copilot_agent import can't break the fallback.
            budget = timeout_seconds or agentic_int("budget_seconds", 150)
            agentic_spent_budget = timed_out or time.monotonic() - t0 >= budget / 2
            # Let the caller fold what the failed agentic turn already gathered
            # (trace_out) into the requests prompt — no new searches, no extra
            # time. Called even with nothing gathered so the caller sees every
            # fallback (on failover, this provider's). Best-effort: a broken
            # hook keeps the original prompt.
            if fallback_user is not None:
                try:
                    user = fallback_user(list(trace_out or [])) or user
                except Exception:
                    logger.exception("fallback_user hook failed; using the original prompt")

            if tools:
                system += NO_TOOLS_NOTE

    client = make_client(cfg, max_tokens=max_tokens, timeout_seconds=timeout_seconds)
    if agentic_spent_budget:
        # The turn already burned (most of) its budget; a slow backend won't get
        # faster over 4 x timeout_seconds of retries (measured: 605s per
        # platform interpret before this — long enough that the UI sat on
        # "interpreting…" forever). One attempt, then fail over.
        client.max_retries = 0
    result = client.chat_json(system, user)  # raises LLMError
    return result, "requests", client.last_usage


def chat_json(session_key, system, user, cfg, max_tokens=None, timeout_seconds=None, tools=False, mask_mode=None, user_name=None,
              trace_out=None, fallback_user=None, anchor=None):
    # ponytail: resolve_providers reads the conf stanzas on every call (one local
    # splunkd conf read). Negligible next to a multi-second LLM call; cache it if
    # it ever shows up in a profile.
    import copilot_masking
    if copilot_masking.active_vault() is not None:  # prompt carries `x#N` placeholders
        system = system + copilot_masking.PLACEHOLDER_NOTE
    from copilot_providers import resolve_providers
    providers = resolve_providers(session_key, cfg)
    trace = {"trace_out": trace_out, "fallback_user": fallback_user, "anchor": anchor}

    def attempt(pcfg, can_fail_over):
        """One provider, once. Records the breaker success; the caller records
        failures (single path here, the provider loop in ee/llm_failover.py)."""
        pid = pcfg.get("_provider_id", "primary")
        result, engine, usage = _try_one(session_key, system, user, pcfg, max_tokens, timeout_seconds, tools,
                                         mask_mode, user_name, can_fail_over=can_fail_over, **trace)
        _record_success(pid)
        # Always a dict now (agentic used to give None): every consumer reads
        # token keys via .get(), so an empty-token dict audits exactly like None.
        usage = dict(usage or {}, provider=pid, served_model=pcfg.get("model"))
        # Every answer's SPL is shown or run as written: same time-bound rewrite
        # run_spl applies, no dangling pipe (copilot_toolguard.tidy_result).
        # The one exit for both engines (_try_one's agentic and requests
        # returns), before any handler unmasks: placeholders ride through as text.
        from copilot_toolguard import tidy_result
        return tidy_result(result), engine, usage

    if len(providers) > 1:
        # Enterprise (ee/llm_failover.py): trying the extra providers in turn.
        # Without ee/ or the entitlement the extras stay configured but the router
        # answers on the primary alone. Degrade, never refuse.
        # ponytail: one license check per multi-provider call (cached verifier +
        # one storage read) — noise next to the LLM call itself.
        from ee_loader import try_ee
        failover = try_ee("llm_failover", session_key)
        if failover is not None and failover.available(session_key):
            return failover.complete(sys.modules[__name__], session_key, providers, attempt)
        logger.info("llm_failover not available — using the primary provider only")

    pcfg = providers[0]
    pid = pcfg.get("_provider_id", "primary")
    if _breaker_open(pid):
        # The frontend keys the circuit-open message on '熔断'/'circuit'.
        raise CodedLLMError("llm_circuit_open", category="circuit_open", retryable=True)
    try:
        return attempt(pcfg, can_fail_over=False)
    except LLMError as e:
        _record_failure(pid, e)
        raise  # the original error verbatim, as callers / tests expect


# --------------------------------------------------------------------------- #
# Offline self-check — failover selection logic with fakes, no Splunk/network.
# --------------------------------------------------------------------------- #

def demo():
    import copilot_providers as prov

    _breakers.clear()

    calls = []  # (pid) attempted, in order

    def _fake_resolve(session_key, cfg):
        return cfg["_providers"]

    def _make_try(fail_pids, err_category="timeout"):
        def _fn(session_key, system, user, pcfg, *a, **k):
            pid = pcfg["_provider_id"]
            calls.append(pid)
            if pid in fail_pids:
                raise LLMError(f"{pid} boom", category=err_category, retryable=True)
            return {"ok": pid}, "requests", None
        return _fn

    import sys
    self_mod = sys.modules[__name__]  # __main__ when run directly; the real
    # module when imported — either way it's where chat_json/_try_one live.
    orig_resolve = prov.resolve_providers
    orig_try = self_mod._try_one
    # ee.licensing needs splunk.admin; this self-check runs offline, so stand a
    # stub module in for it (llm_failover.available imports it lazily).
    import types
    ent = {"llm_failover": True}
    orig_gate = sys.modules.get("ee.licensing")
    fake_gate = types.ModuleType("ee.licensing")
    fake_gate.entitled = lambda sk, feature: ent.get(feature, False)
    sys.modules["ee.licensing"] = fake_gate
    prov.resolve_providers = _fake_resolve
    try:
        P = lambda pid: {"_provider_id": pid, "base_url": "u", "model": "m", "api_key": "k"}

        # 1) primary healthy -> used, extras never touched
        calls.clear(); _breakers.clear()
        self_mod._try_one = _make_try(set())
        cfg = {"_providers": [P("primary"), P("b1")]}
        r, engine, _ = chat_json("SK", "s", "u", cfg)
        assert r == {"ok": "primary"} and calls == ["primary"], (r, calls)

        # 2)-4) need the provider loop, which is Enterprise (ee/llm_failover.py):
        # the open-source tree has no ee/ and answers on the primary alone.
        import ee_loader
        if ee_loader.EE_INSTALLED:
            # 2) primary fails (outage) -> fail over to b1
            calls.clear(); _breakers.clear()
            self_mod._try_one = _make_try({"primary"})
            r, _, usage = chat_json("SK", "s", "u", cfg)
            assert r == {"ok": "b1"} and calls == ["primary", "b1"], (r, calls)
            assert usage == {"provider": "b1", "served_model": "m"}, usage

            # 3) all fail -> aggregate LLMError, every provider tried
            calls.clear(); _breakers.clear()
            self_mod._try_one = _make_try({"primary", "b1"})
            try:
                chat_json("SK", "s", "u", cfg)
                assert False, "expected raise"
            except LLMError as e:
                assert calls == ["primary", "b1"], calls
                assert "均失败" in str(e), e

            # 4) deterministic error (auth) on primary -> do NOT fail over
            calls.clear(); _breakers.clear()
            self_mod._try_one = _make_try({"primary"}, err_category="auth")
            try:
                chat_json("SK", "s", "u", cfg)
                assert False, "expected raise"
            except LLMError as e:
                assert calls == ["primary"], calls          # stopped, no failover
                assert e.category == "auth", e.category      # original error re-raised

        # 5) single provider, fails -> original error verbatim (legacy parity)
        calls.clear(); _breakers.clear()
        self_mod._try_one = _make_try({"primary"})
        r_cfg = {"_providers": [P("primary")]}
        try:
            chat_json("SK", "s", "u", r_cfg)
            assert False, "expected raise"
        except LLMError as e:
            assert str(e) == "primary boom", str(e)

        # 6) not entitled to llm_failover -> primary only, extras never tried
        calls.clear(); _breakers.clear()
        ent["llm_failover"] = False
        self_mod._try_one = _make_try({"primary"})
        try:
            chat_json("SK", "s", "u", cfg)
            assert False, "expected raise"
        except LLMError as e:
            assert calls == ["primary"], calls
            assert str(e) == "primary boom", str(e)
        ent["llm_failover"] = True

        # 7) breaker opens after threshold -> provider fast-skipped
        _breakers.clear()
        for _ in range(_BREAKER_THRESHOLD):
            _record_failure("x", LLMError("t", category="timeout"))
        assert _breaker_open("x") is True
        _record_success("x")
        assert _breaker_open("x") is False
    finally:
        prov.resolve_providers = orig_resolve
        self_mod._try_one = orig_try
        if orig_gate is None:
            sys.modules.pop("ee.licensing", None)
        else:
            sys.modules["ee.licensing"] = orig_gate

    print("copilot_router self-check OK")


if __name__ == "__main__":
    demo()
