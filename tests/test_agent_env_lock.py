# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""copilot_agent hands per-turn settings to the tool subprocess through the
process-global os.environ; the MCP server runs turns concurrently in threads.
Each spawn must see only its own turn's mask / vault / user / anchor, and the
mask must never be missing while a turn's tools are live (2.0.17-rc4)."""
from __future__ import annotations

import json
import os
import sys
import threading
import time
import types

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(_ROOT, "bin"), os.path.join(_ROOT, "bin", "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import copilot_agent  # noqa: E402
import test_agentic_budget as _budget  # noqa: E402

pytest.importorskip("httpx")

KEYS = copilot_agent.TOOL_ENV_KEYS


class _Vault:
    def __init__(self, name):
        self.name = name

    def share(self):
        return f"/vault/{self.name}", f"key-{self.name}"

    def absorb(self, path, key):
        pass


@pytest.fixture
def fake_splunklib(monkeypatch):
    """splunklib.ai stand-ins: the Agent snapshots os.environ when it 'spawns'
    the tool subprocess (exactly what splunklib does: env=dict(os.environ)),
    after yielding to let other threads interleave."""
    spawns = []
    local = threading.local()

    class Agent:
        def __init__(self, tool_settings=None, **kw):
            self.tools = tool_settings.local

        async def __aenter__(self):
            import asyncio
            await asyncio.sleep(0.05)  # widen the window a racing turn would hit
            if self.tools:
                spawns.append((local.turn, {k: os.environ.get(k) for k in KEYS}))
            return self

        async def __aexit__(self, *a):
            return False

        async def invoke(self, msgs):
            import asyncio
            await asyncio.sleep(0.05)
            return types.SimpleNamespace(final_message=types.SimpleNamespace(content='{"ok": 1}'))

    class ToolSettings:
        def __init__(self, local, remote):
            self.local = local

    ai = types.ModuleType("splunklib.ai")
    ai.Agent, ai.OpenAIModel = Agent, lambda **kw: None
    msgs = types.ModuleType("splunklib.ai.messages")
    msgs.HumanMessage = lambda content: content
    ts = types.ModuleType("splunklib.ai.tool_settings")
    ts.ToolSettings = ToolSettings
    client = types.ModuleType("splunklib.client")
    client.connect = lambda **kw: None
    pkg = types.ModuleType("splunklib")
    pkg.ai, pkg.client = ai, client
    for name, mod in (("splunklib", pkg), ("splunklib.ai", ai), ("splunklib.ai.messages", msgs),
                      ("splunklib.ai.tool_settings", ts), ("splunklib.client", client)):
        monkeypatch.setitem(sys.modules, name, mod)
    monkeypatch.setattr(copilot_agent.copilot_bootstrap, "setup_lib_path", lambda: None)
    monkeypatch.setattr(copilot_agent, "_fix_ssl_env", lambda: None)
    monkeypatch.setattr(copilot_agent, "_load_index_whitelist", lambda: "")
    monkeypatch.setattr(copilot_agent, "_emit_tool_trace", lambda calls, mode: None)
    monkeypatch.setattr(copilot_agent.copilot_masking, "active_vault", lambda: getattr(local, "vault", None))
    for k in KEYS:
        monkeypatch.delenv(k, raising=False)
    return spawns, local


CFG = {"base_url": "http://llm", "model": "m", "api_key": "k"}


def _turn(local, name, mode, anchor, tools=True, errors=None):
    local.turn, local.vault = name, _Vault(name)
    try:
        copilot_agent.agentic_chat_json("sk", "sys", "u", CFG, tools=tools, mask_mode=mode,
                                        user_name=f"user-{name}", anchor=anchor, timeout_seconds=30)
    except Exception as e:  # pragma: no cover - surfaced below
        errors.append(e)


def test_concurrent_turns_each_spawn_with_their_own_env(fake_splunklib):
    spawns, local = fake_splunklib
    errors = []
    turns = [("a", "cloud", "2026-10-03T15:01:59+08:00"), ("b", "private", "2026-09-01T00:00:00Z"),
             ("c", "cloud", None), ("d", "private", "2026-08-15T12:00:00Z")]
    th = [threading.Thread(target=_turn, args=(local, n, m, a), kwargs={"errors": errors}) for n, m, a in turns]
    for t in th:
        t.start()
    for t in th:
        t.join()
    assert not errors
    assert len(spawns) == 4
    want = {n: (m, a) for n, m, a in turns}
    for name, env in spawns:
        mode, anchor = want[name]
        assert env["RST_COPILOT_TOOL_MASK"] == mode            # never empty / never another turn's
        assert env["RST_COPILOT_TOOL_USER"] == f"user-{name}"
        assert env["RST_COPILOT_TOOL_VAULT"] == f"/vault/{name}"
        assert env["RST_COPILOT_TOOL_VAULT_KEY"] == f"key-{name}"
        assert env["RST_COPILOT_TOOL_ANCHOR"] == anchor
        assert env["RST_COPILOT_TOOL_TRACE"]
    assert not any(k in os.environ for k in KEYS)  # all popped after the turns


def test_tools_off_turn_runs_alongside_and_leaves_env_alone(fake_splunklib):
    spawns, local = fake_splunklib
    errors = []
    a = threading.Thread(target=_turn, args=(local, "a", "cloud", None), kwargs={"errors": errors})
    b = threading.Thread(target=_turn, args=(local, "b", "cloud", None), kwargs={"tools": False, "errors": errors})
    a.start()
    time.sleep(0.01)
    b.start()
    a.join()
    b.join()
    assert not errors and [n for n, _ in spawns] == ["a"]
    assert not any(k in os.environ for k in KEYS)


def test_lock_wait_counts_against_the_budget(fake_splunklib, monkeypatch):
    _, local = fake_splunklib
    from copilot_llm import LLMError

    copilot_agent._TOOL_ENV_LOCK.acquire()
    try:
        local.turn, local.vault = "x", None
        with pytest.raises(LLMError) as e:
            copilot_agent.agentic_chat_json("sk", "s", "u", CFG, tools=True, mask_mode="cloud", timeout_seconds=0.2)
        assert e.value.category == "timeout"
    finally:
        copilot_agent._TOOL_ENV_LOCK.release()
    assert not any(k in os.environ for k in KEYS)


# ------------------------------------------- MCP server: its own startup env
def test_turn_restores_the_servers_own_env(fake_splunklib, monkeypatch):
    """The MCP server keeps mask / whitelist / MAX=0 in os.environ for its
    in-process read tools; a turn must hand them back, not pop them."""
    spawns, local = fake_splunklib
    startup = {"RST_COPILOT_TOOL_MASK": "cloud", "RST_COPILOT_TOOL_INDEXES": "fw,auth",
               "RST_COPILOT_TOOL_MAX": "0"}
    for k, v in startup.items():
        monkeypatch.setenv(k, v)
    _turn(local, "t", "private", "2026-10-03T15:01:59+08:00", errors=[])
    (name, env), = spawns
    assert env["RST_COPILOT_TOOL_MASK"] == "private" and env["RST_COPILOT_TOOL_MAX"] != "0"  # the turn's own
    assert {k: os.environ.get(k) for k in startup} == startup                               # server's back
    for k in ("RST_COPILOT_TOOL_ANCHOR", "RST_COPILOT_TOOL_USER", "RST_COPILOT_TOOL_TRACE",
              "RST_COPILOT_TOOL_VAULT", "RST_COPILOT_TOOL_VAULT_KEY"):
        assert k not in os.environ, k                                                       # absent before -> after


def test_turn_does_not_inherit_server_only_keys(fake_splunklib, monkeypatch):
    spawns, local = fake_splunklib
    monkeypatch.setenv("RST_COPILOT_TOOL_ANCHOR", "2020-01-01T00:00:00Z")  # stray value
    _turn(local, "t", "cloud", None, errors=[])
    assert spawns[0][1]["RST_COPILOT_TOOL_ANCHOR"] is None
    assert os.environ["RST_COPILOT_TOOL_ANCHOR"] == "2020-01-01T00:00:00Z"


def test_first_tools_import_waits_for_a_live_turn(tmp_path, monkeypatch):
    """tools.py captures env at import: its first import in the MCP server must
    not land inside a turn's env."""
    mt = pytest.importorskip("ee.mcp_tools")

    (tmp_path / "tools.py").write_text("import os\nMASK = os.environ.get('RST_COPILOT_TOOL_MASK')\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, "tools", raising=False)
    monkeypatch.setenv("RST_COPILOT_TOOL_MASK", "cloud")           # server startup value
    got = []
    copilot_agent._TOOL_ENV_LOCK.acquire()                           # a turn is live ...
    os.environ["RST_COPILOT_TOOL_MASK"] = "private"                  # ... with its own env
    t = threading.Thread(target=lambda: got.append(mt.import_tools().MASK))
    t.start()
    time.sleep(0.1)
    assert t.is_alive() and not got                                  # blocked, not importing now
    os.environ["RST_COPILOT_TOOL_MASK"] = "cloud"                    # turn restores ...
    copilot_agent._TOOL_ENV_LOCK.release()                           # ... and ends
    t.join(5)
    assert got == ["cloud"]
    sys.modules.pop("tools", None)


def test_lock_acquire_failure_path_cannot_leak_the_lock(fake_splunklib, monkeypatch):
    """Anything raising right after acquire must still release (lock inside try)."""
    _, local = fake_splunklib
    local.turn, local.vault = "x", None
    # Fail inside the critical section (index whitelist read) and check release.
    monkeypatch.setattr(copilot_agent, "_load_index_whitelist", lambda: (_ for _ in ()).throw(ValueError("boom")))
    with pytest.raises(ValueError):
        copilot_agent.agentic_chat_json("sk", "s", "u", CFG, tools=True, mask_mode="cloud", timeout_seconds=5)
    assert copilot_agent._TOOL_ENV_LOCK.acquire(timeout=0.5)
    copilot_agent._TOOL_ENV_LOCK.release()
    assert not any(k in os.environ for k in KEYS)


# ------------------------------------------------ review test gaps (rev-trace)
def test_lock_timeout_falls_back_to_one_shot_requests(fake_splunklib, monkeypatch):
    """A turn that can't get the tool env within its budget goes through
    router.chat_json to the requests engine, with no retries (budget spent)."""
    import copilot_bootstrap
    import copilot_config
    import copilot_providers
    import copilot_router

    _, local = fake_splunklib
    local.turn, local.vault = "x", None
    fc = _budget.FakeClient()
    monkeypatch.setattr(copilot_config, "make_client", lambda *a, **k: fc)
    monkeypatch.setattr(copilot_bootstrap, "agentic_available", lambda: True)
    monkeypatch.setattr(copilot_providers, "resolve_providers", lambda *a, **k: [dict(CFG, _provider_id="primary")])
    copilot_router._breakers.clear()
    copilot_agent._TOOL_ENV_LOCK.acquire()   # another MCP turn holds the tools
    try:
        result, engine, _ = copilot_router.chat_json("sk", "s", "u", CFG, timeout_seconds=0.2,
                                                     tools=True, mask_mode="cloud")
    finally:
        copilot_agent._TOOL_ENV_LOCK.release()
        copilot_router._breakers.clear()
    assert engine == "requests" and result == {"ok": True}
    assert fc.max_retries == 0


def test_read_tools_imported_after_a_turn_still_mask_and_whitelist(fake_splunklib, monkeypatch):
    """MCP server: startup MASK / INDEXES survive an agentic turn, and bin/tools.py
    imported afterwards enforces them."""
    import importlib

    spawns, local = fake_splunklib
    monkeypatch.setenv("RST_COPILOT_TOOL_MASK", "cloud")
    monkeypatch.setenv("RST_COPILOT_TOOL_INDEXES", "fw")
    monkeypatch.setenv("RST_COPILOT_TOOL_MAX", "0")
    _turn(local, "t", "private", None, errors=[])
    assert spawns[0][1]["RST_COPILOT_TOOL_MASK"] == "private"

    reg = types.ModuleType("splunklib.ai.registry")

    class ToolRegistry:
        def tool(self, *a, **k):
            return lambda fn: fn

    reg.ToolContext, reg.ToolRegistry = object, ToolRegistry
    sys.modules["splunklib.ai"].registry = reg
    monkeypatch.setitem(sys.modules, "splunklib.ai.registry", reg)
    monkeypatch.setitem(sys.modules, "splunklib.results", types.ModuleType("splunklib.results"))
    monkeypatch.delitem(sys.modules, "tools", raising=False)
    tools = pytest.importorskip("ee.mcp_tools").import_tools()
    try:
        tools._rows = lambda ctx, q, n: [{"src_ip": "10.1.2.3", "user": "alice"}]
        ctx = types.SimpleNamespace(service=None)
        assert "not in the allowed set" in tools.run_spl(ctx, "index=secret | head 1")
        row = json.loads(tools.run_spl(ctx, "index=fw | head 1"))["rows"][0]
        assert row["src_ip"] != "10.1.2.3" and row["user"] != "alice"  # masked (cloud)
    finally:
        sys.modules.pop("tools", None)
        importlib.invalidate_caches()
