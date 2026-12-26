# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Agentic tool-call budget + one-shot requests fallback after an agentic timeout.

Measured 2026-09-18: one alert investigation ran 20-23 tool calls (~210s), timed
out, then the requests fallback retried 4 x 120s (platform interpret: 605s).
"""
from __future__ import annotations

import importlib
import json
import os
import sys

import pytest
from ee_stub import set_entitled  # noqa: E402

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(_ROOT, "bin"), os.path.join(_ROOT, "bin", "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import copilot_bootstrap  # noqa: E402
import copilot_config  # noqa: E402
import copilot_providers  # noqa: E402
import copilot_router  # noqa: E402
from copilot_llm import LLMError  # noqa: E402

_PRIMARY = {"_provider_id": "primary", "base_url": "u", "model": "m", "api_key": "k"}


# ---------------------------------------------------------------- tools budget
@pytest.fixture
def tools_mod(monkeypatch):
    """Import bin/tools.py with a cap of 2; stub the splunklib.ai registry so the
    module imports without the vendored stack."""
    import types

    reg = types.ModuleType("splunklib.ai.registry")

    class ToolContext:  # noqa: D401 - stand-in
        pass

    class ToolRegistry:
        def __init__(self, *a, **k):
            pass

        def tool(self, *a, **k):
            return lambda fn: fn

        def run(self):
            pass

    reg.ToolContext, reg.ToolRegistry = ToolContext, ToolRegistry
    ai = types.ModuleType("splunklib.ai")
    ai.registry = reg
    splunklib = types.ModuleType("splunklib")
    splunklib.ai = ai
    monkeypatch.setitem(sys.modules, "splunklib", splunklib)
    monkeypatch.setitem(sys.modules, "splunklib.ai", ai)
    monkeypatch.setitem(sys.modules, "splunklib.ai.registry", reg)
    monkeypatch.setitem(sys.modules, "splunklib.results", types.ModuleType("splunklib.results"))
    monkeypatch.setenv("RST_COPILOT_TOOL_MAX", "2")
    monkeypatch.setenv("RST_COPILOT_TOOL_TRACE", "")
    sys.modules.pop("tools", None)
    mod = importlib.import_module("tools")
    yield mod
    sys.modules.pop("tools", None)


def test_tools_stop_past_the_cap(tools_mod):
    calls = []
    tools_mod._trace = lambda tool, ok, **extra: calls.append((tool, ok, extra))
    assert tools_mod._over_budget() == ""
    assert tools_mod._over_budget() == ""
    msg = tools_mod._over_budget()
    assert json.loads(msg)["error"].startswith("tool budget exhausted")
    assert calls == [("budget", False, {"calls": 3, "max": 2})]
    # Every registered tool short-circuits on the same gate.
    class Ctx:  # noqa: D401
        service = None

    assert tools_mod.list_indexes(Ctx()) == msg


def test_tools_unlimited_when_env_blank(monkeypatch, tools_mod):
    monkeypatch.setattr(tools_mod, "_TOOL_MAX", 0)
    for _ in range(50):
        assert tools_mod._over_budget() == ""


# ------------------------------------------------------------- conf readers
def test_agentic_int_defaults(monkeypatch):
    monkeypatch.setattr(copilot_config, "_agentic_stanza", lambda: {"max_tool_calls": "5", "budget_seconds": "x"})
    assert copilot_config.agentic_int("max_tool_calls", 8) == 5
    assert copilot_config.agentic_int("budget_seconds", 120) == 120
    monkeypatch.setattr(copilot_config, "_agentic_stanza", lambda: {"max_tool_calls": "0"})
    assert copilot_config.agentic_int("max_tool_calls", 8) == 8


# ------------------------------------------------- router: one-shot fallback
class FakeClient:
    def __init__(self):
        self.max_retries = 3
        self.last_usage = None

    def chat_json(self, system, user):
        return {"ok": True}


@pytest.fixture(autouse=True)
def _router_env(monkeypatch):
    copilot_router._breakers.clear()
    monkeypatch.setattr(copilot_providers, "resolve_providers", lambda *a, **k: [dict(_PRIMARY)])
    yield
    copilot_router._breakers.clear()


def _agentic_raises(category):
    import copilot_agent

    def boom(*a, **k):
        raise LLMError("agentic", category=category, retryable=True)

    return copilot_agent, boom


def test_requests_fallback_is_one_shot_after_agentic_timeout(monkeypatch):
    fc = FakeClient()
    monkeypatch.setattr(copilot_config, "make_client", lambda *a, **k: fc)
    monkeypatch.setattr(copilot_bootstrap, "agentic_available", lambda: True)
    mod, boom = _agentic_raises("timeout")
    monkeypatch.setattr(mod, "agentic_chat_json", boom)
    assert copilot_router.chat_json("sk", "sys", "user", cfg={})[0]["ok"] is True
    assert fc.max_retries == 0


def test_requests_fallback_keeps_retries_on_other_agentic_errors(monkeypatch):
    fc = FakeClient()
    monkeypatch.setattr(copilot_config, "make_client", lambda *a, **k: fc)
    monkeypatch.setattr(copilot_bootstrap, "agentic_available", lambda: True)
    mod, boom = _agentic_raises("server")
    monkeypatch.setattr(mod, "agentic_chat_json", boom)
    copilot_router.chat_json("sk", "sys", "user", cfg={})
    assert fc.max_retries == 3


def test_requests_fallback_is_one_shot_after_slow_agentic_failure(monkeypatch):
    # 09-23: a reasoning model returned invalid JSON after most of the budget;
    # 4 full-timeout retries followed and the UI sat on "interpreting…".
    fc = FakeClient()
    monkeypatch.setattr(copilot_config, "make_client", lambda *a, **k: fc)
    monkeypatch.setattr(copilot_bootstrap, "agentic_available", lambda: True)
    clock = iter([0.0, 70.0])
    monkeypatch.setattr(copilot_router.time, "monotonic", lambda: next(clock))
    mod, boom = _agentic_raises("bad_json")
    monkeypatch.setattr(mod, "agentic_chat_json", boom)
    copilot_router.chat_json("sk", "sys", "user", cfg={}, timeout_seconds=120)
    assert fc.max_retries == 0


# ------------------------------------- hung primary: fail over within ~timeout
@pytest.mark.needs_ee
def test_agentic_timeout_fails_over_without_requests_retry_on_same_provider(monkeypatch):
    # 2026-10-08 real run: a hung primary held the turn ~129s (agentic budget,
    # then a requests try on the same provider) before the backup answered.
    import copilot_agent
    import copilot_kvstore

    def no_kv(sk):
        raise RuntimeError("no kv")

    backup = {"_provider_id": "backup", "base_url": "b", "model": "m2", "api_key": "k"}
    monkeypatch.setattr(copilot_providers, "resolve_providers", lambda *a, **k: [dict(_PRIMARY), dict(backup)])
    set_entitled(monkeypatch, lambda sk, f: True)
    monkeypatch.setattr(copilot_kvstore, "KVStore", no_kv)
    monkeypatch.setattr(copilot_bootstrap, "agentic_available", lambda: True)

    def agentic(sk, system, user, cfg, **k):
        if cfg["_provider_id"] == "primary":
            e = LLMError("hung", category="timeout", retryable=True)
            e.provider_hung = hung
            raise e
        return {"ok": "backup"}

    monkeypatch.setattr(copilot_agent, "agentic_chat_json", agentic)
    made = []
    monkeypatch.setattr(copilot_config, "make_client", lambda cfg, **k: made.append(cfg) or FakeClient())

    hung = True
    result, engine, usage = copilot_router.chat_json("sk", "sys", "user", cfg={})
    assert result == {"ok": "backup"} and engine == "agentic" and usage["provider"] == "backup"
    assert made == []  # no requests attempt burned on the hung primary

    # A whole-turn budget timeout (provider answered, turn was just long) keeps
    # the one-shot requests fallback on the same provider.
    copilot_router._breakers.clear()
    hung = False
    result, engine, usage = copilot_router.chat_json("sk", "sys", "user", cfg={})
    assert engine == "requests" and usage["provider"] == "primary"
    assert [c["_provider_id"] for c in made] == ["primary"]


def test_request_timeout_reads_llm_timeout_seconds():
    import copilot_agent
    assert copilot_agent._request_timeout({"timeout_seconds": "45"}) == 45
    assert copilot_agent._request_timeout({}) == 60
    assert copilot_agent._request_timeout({"timeout_seconds": "x"}) == 60


def test_http_client_forces_timeout_and_fails_fast_after_one_timeout():
    import asyncio

    httpx = pytest.importorskip("httpx")  # vendored in the package, not in the CI venv

    import copilot_agent

    seen = []

    def handler(request):
        seen.append(request.extensions["timeout"])
        raise httpx.ReadTimeout("hung", request=request)

    async def run():
        client = copilot_agent._make_http_client(7)
        client._transport = httpx.MockTransport(handler)
        async with client:
            # langchain-openai -> AsyncOpenAI stamps timeout=None on each request.
            req = client.build_request("POST", "http://llm/v1/chat/completions", timeout=None)
            with pytest.raises(httpx.ReadTimeout):
                await client.send(req)
            assert client.timed_out
            with pytest.raises(httpx.ReadTimeout):  # the SDK's retry: no second wait
                await client.send(client.build_request("POST", "http://llm/v1/chat/completions"))

    asyncio.run(run())
    assert len(seen) == 1 and seen[0]["read"] == 7


def test_run_spl_rewrites_iso_time_before_running(tools_mod):
    ran = []
    tools_mod._rows = lambda ctx, spl, count: ran.append(spl) or []
    tools_mod._trace = lambda *a, **k: None
    out = json.loads(tools_mod.run_spl(None, 'index=wp earliest="2026-10-11T14:00:00Z" | head 1'))
    assert out["ok"] and ran == ["search index=wp earliest=1791727200 | head 1"]


def test_agentic_conf_is_reread_per_request(monkeypatch, tmp_path):
    """Pooled handler processes outlive a Settings edit: max_tool_calls changed via
    REST must apply on the next request without a splunkd restart."""
    import types

    def read_conf(path):  # tiny stand-in for cli_common.readConfFile
        out, cur = {}, None
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if line.startswith("["):
                cur = out.setdefault(line[1:-1], {})
            elif "=" in line:
                k, v = line.split("=", 1)
                cur[k.strip()] = v.strip()
        return out

    clilib = types.ModuleType("splunk.clilib")
    clilib.cli_common = types.SimpleNamespace(readConfFile=read_conf)
    monkeypatch.setitem(sys.modules, "splunk.clilib", clilib)
    monkeypatch.setattr(copilot_config, "_APP_DIR", str(tmp_path))
    (tmp_path / "default").mkdir()
    (tmp_path / "local").mkdir()
    (tmp_path / "default" / "copilot.conf").write_text("[agentic]\nmax_tool_calls = 8\nbudget_seconds = 120\n")
    assert copilot_config.agentic_int("max_tool_calls", 8) == 8
    (tmp_path / "local" / "copilot.conf").write_text("[agentic]\nmax_tool_calls = 12\n[limits]\nagentic_index_whitelist = wp\n")
    assert copilot_config.agentic_int("max_tool_calls", 8) == 12
    assert copilot_config.agentic_int("budget_seconds", 1) == 120  # default layer still read
    import copilot_agent
    assert copilot_agent._load_index_whitelist() == "wp"



def test_index_whitelist_read_fails_closed(monkeypatch, tmp_path):
    """A copilot.conf that can't be read must not drop a configured whitelist
    (the old reader returned '' = unrestricted)."""
    import types

    from copilot_toolguard import disallowed_indexes, parse_indexes, unscoped_search

    def boom(path):
        raise OSError("locked")

    clilib = types.ModuleType("splunk.clilib")
    clilib.cli_common = types.SimpleNamespace(readConfFile=boom)
    monkeypatch.setitem(sys.modules, "splunk.clilib", clilib)
    monkeypatch.setattr(copilot_config, "_APP_DIR", str(tmp_path))
    (tmp_path / "local").mkdir()
    (tmp_path / "local" / "copilot.conf").write_text("[limits]\nagentic_index_whitelist = wp\n")
    wl = parse_indexes(copilot_config.load_index_whitelist())
    assert disallowed_indexes("index=wp | head 1", wl) == ["wp"]
    assert unscoped_search("sourcetype=x | head 1", wl)
    assert copilot_config.agentic_int("max_tool_calls", 12) == 12  # [agentic] still degrades to defaults


def test_system_local_copilot_conf_outranks_the_app(monkeypatch, tmp_path):
    import types
    clilib = types.ModuleType("splunk.clilib")
    clilib.cli_common = types.SimpleNamespace(
        readConfFile=lambda p: {"limits": {"agentic_index_whitelist": "sys" if "system" in p else "app"}})
    monkeypatch.setitem(sys.modules, "splunk.clilib", clilib)
    monkeypatch.setattr(copilot_config, "_APP_DIR", str(tmp_path / "app"))
    monkeypatch.setenv("SPLUNK_HOME", str(tmp_path / "home"))
    for d in (tmp_path / "app" / "local", tmp_path / "home" / "etc" / "system" / "local"):
        d.mkdir(parents=True)
        (d / "copilot.conf").write_text("")
    assert copilot_config.load_index_whitelist() == "sys"


def test_shipped_agentic_defaults_agree():
    """default/copilot.conf, copilot_agent and the router's fallback mirror must
    carry the same cap / budget (12 calls, 150 s since 2026-10-12)."""
    import configparser

    import copilot_agent
    conf = configparser.ConfigParser(interpolation=None, strict=False)
    conf.read(os.path.join(_ROOT, "default", "copilot.conf"), encoding="utf-8")
    assert int(conf["agentic"]["max_tool_calls"]) == copilot_agent.AGENTIC_DEFAULT_MAX_TOOL_CALLS == 12
    assert int(conf["agentic"]["budget_seconds"]) == copilot_agent.AGENTIC_DEFAULT_TIMEOUT == 150
    src = open(os.path.join(_ROOT, "bin", "copilot_router.py"), encoding="utf-8").read()
    assert f'agentic_int("budget_seconds", {copilot_agent.AGENTIC_DEFAULT_TIMEOUT})' in src
