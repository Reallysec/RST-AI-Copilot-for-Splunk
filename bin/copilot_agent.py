# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Agentic LLM path via the official splunklib.ai Agent + OpenAIModel (Ark).

Runs the async Agent synchronously (asyncio.run) for the sync REST handlers.
We do NOT use the Agent's structured-output (output_schema): Ark over the
langchain OpenAI engine doesn't satisfy langchain's structured_response
strategy, so we take the free-form final message and parse the JSON object
ourselves — identical contract to the requests path (copilot_llm)."""

import asyncio
import json
import logging
import os
import tempfile
import threading
import time

import copilot_bootstrap
import copilot_masking

logger = logging.getLogger(__name__)


def _load_index_whitelist() -> str:
    """copilot.conf [limits] agentic_index_whitelist, fresh per request. '' when
    unset -> tools stay unrestricted; unreadable -> fail closed (copilot_config)."""
    from copilot_config import load_index_whitelist
    return load_index_whitelist()


def _agentic_int(name, default):
    try:
        from copilot_config import agentic_int
        return agentic_int(name, default)
    except Exception:
        return default


def _agentic_feature_kwargs(agent_cls) -> dict:
    """POC keeps the Agent's reflection + planning OFF (copilot.conf [agentic]
    reflect_enabled / planner_enabled, both default 0 — flip to 1 to enable).
    Reflection re-critiques the model's own answer; planning decomposes into
    sub-steps — both add LLM round-trips for marginal gain here.

    The vendored splunklib.ai Agent isn't in this repo and we don't know which
    constructor param names it uses for these, so we map each flag to the
    candidate names it might expose and pass only the ones its signature actually
    accepts (signature-filtered). Unknown params are dropped — a SDK that lacks
    the knob, or already defaults it off, is unaffected. Never raises."""
    try:
        from copilot_config import agentic_feature_flag
        reflect_on = agentic_feature_flag("reflect_enabled", default=False)
        planner_on = agentic_feature_flag("planner_enabled", default=False)
        candidates = {
            "reflect": reflect_on, "reflection": reflect_on, "enable_reflection": reflect_on,
            "planner": planner_on, "planning": planner_on, "enable_planning": planner_on,
            "use_planner": planner_on,
        }
        import inspect
        accepted = set(inspect.signature(agent_cls).parameters)
        return {k: v for k, v in candidates.items() if k in accepted}
    except Exception:
        return {}


# Trace keys that carry query text (model-written SPL, Splunk's error message)
# or data (run_spl's masked rows, kept for the requests fallback's context).
# Query text goes to the analyst's UI / analysis record only; the audit event stays
# metadata-only (tool, ok, step, ms, counts, error, index names) — every tool's
# errors are coded (search_failed / not_read_only:… / index_* / kb_unavailable /
# request_failed …) with the masked exception text kept in `message`.
_TRACE_TEXT_KEYS = ("spl", "message", "evidence")


def _is_refused(c) -> bool:
    """A call the guard or the budget turned away (never run) — not a tool that
    ran and failed (search_failed, egress_disabled …). Both the UI trace's
    "refused" flag and the audit's refused_calls count use this."""
    return bool(c.get("refused")) or c.get("tool") == "budget"


def _emit_tool_trace(calls, mask_mode):
    """Record ONE audit event for what the agent's tool subprocess did so
    operators can see the autonomous probing (operation=agentic_tools).
    Best-effort — never raises into the request."""
    try:
        if not calls:
            return
        calls = [{k: v for k, v in c.items() if k not in _TRACE_TEXT_KEYS} for c in calls]
        from copilot_audit import record
        tools_used = sorted({c.get("tool", "") for c in calls if c.get("tool")})
        refused = sum(1 for c in calls if _is_refused(c))
        record(
            "agentic_tools", None, engine="agentic", masking_mode=mask_mode or "",
            tool_calls=len(calls), tools=",".join(tools_used), refused_calls=refused,
            detail=json.dumps(calls, ensure_ascii=False)[:2000],
        )
    except Exception:
        pass


# Display cap for the per-turn trace returned to the UI and persisted with the
# analysis record (KV): a turn makes <= max_tool_calls real calls plus one
# "budget" refusal per call past the cap, so 20 is generous. SPL is clipped so
# the whole conclusion stays well under the 60 000-char investigation arg the
# report / notify / ticket actions post back (copilot_incident_handler).
UI_TRACE_MAX_STEPS = 20
UI_TRACE_MAX_SPL = 1000
_UI_ARG_KEYS = ("index", "sourcetype", "indexes")


def ui_trace(calls) -> list:
    """Shape the raw tool-call records into what InvestigationDialog renders:
    {tool, args, hit_count, error, step, duration_ms, refused, truncated}.
    ``args`` is the SPL itself for run_spl (readable in the UI's <pre>), else a
    JSON object of the scalar call args. ``hit_count`` is the rows fetched —
    run_spl fetches at most tools.RUN_SPL_CAP (20), so ``truncated`` means ">= 20"."""
    # The trace keeps the model's tokenized SPL (it also feeds the requests
    # fallback prompt via evidence_context). Only here, shaping it for the
    # analyst's own UI/record, are placeholders swapped for real values.
    vault = copilot_masking.active_vault()
    out = []
    for c in (calls or [])[:UI_TRACE_MAX_STEPS]:
        if not isinstance(c, dict):
            continue
        if c.get("spl"):
            args = str(c["spl"])
            if vault is not None:
                try:
                    args = vault.unmask_spl(args)
                except ValueError:
                    pass  # unrestorable -> shown as the model wrote it
            args = args[:UI_TRACE_MAX_SPL]
        else:
            args = json.dumps({k: c[k] for k in _UI_ARG_KEYS if k in c}, ensure_ascii=False)
        err = None
        if c.get("ok") is False:
            err = str(c.get("error") or c.get("tool") or "failed")
            if c.get("message"):
                msg = str(c["message"])
                err += ": " + (vault.unmask_text(msg) if vault is not None else msg)
        hits = c.get("row_count", c.get("count", 0))
        out.append({
            "tool": str(c.get("tool") or ""),
            "args": args,
            "hit_count": hits if isinstance(hits, int) else 0,
            "error": err,
            "step": c.get("step"),
            "duration_ms": c.get("ms"),
            "refused": _is_refused(c),
            "truncated": bool(c.get("truncated")),
        })
    return out


# Wall-clock budget for an agentic turn when the caller doesn't pass one
# (NL→SPL / detection). Generous because tool-calling does several round-trips,
# but finite so a hang can't block the request forever. copilot.conf [agentic]
# budget_seconds overrides it; handlers that pass timeout_seconds override both.
# 150 (was 120) so the 12-call cap fits a slower model (~10 s a call).
AGENTIC_DEFAULT_TIMEOUT = 150
# Tool-call cap per turn, handed to the tool subprocess via env. Measured
# 2026-09-18: one alert investigation ran 20-23 tool calls (~210s) before the
# turn timed out and the whole thing fell back to a plain requests call — the
# evidence gathered was thrown away. Past the cap every tool returns a "budget
# exhausted, answer now" error so the model wraps up with what it has.
# 8 -> 12 (2026-10-12): an investigation spent all 8 at ~4-5 s a round (~46 s)
# and stopped short of the persistence/exfil tail; 12 is ~60-70 s, under 180.
AGENTIC_DEFAULT_MAX_TOOL_CALLS = 12


def _request_timeout(cfg) -> int:
    """[llm] timeout_seconds (or the provider's override) — the same per-request
    bound the requests engine uses (copilot_config.make_client)."""
    try:
        return max(1, int(cfg.get("timeout_seconds") or 60))
    except (TypeError, ValueError):
        return 60


def _make_http_client(timeout):
    """httpx client for OpenAIModel: every request bounded by ``timeout``, and once
    one request in this turn timed out every later one fails immediately. The
    openai SDK retries timeouts (2x by default) and OpenAIModel exposes no
    max_retries, so this keeps a hung provider at ~1 x timeout_seconds, not 3x.
    Overrides send() rather than the transport so env proxies still apply (httpx
    ignores them when a custom transport is passed). httpx is imported here
    because it lives in bin/lib, on sys.path only after setup_lib_path()."""
    import httpx

    class _FailFastClient(httpx.AsyncClient):
        timed_out = False

        async def send(self, request, **kwargs):
            if self.timed_out:
                raise httpx.ReadTimeout("provider already timed out this turn", request=request)
            # langchain-openai hands AsyncOpenAI timeout=None explicitly, which
            # the SDK stamps on every request as "no timeout" — so the client
            # default alone is ignored. Force ours on the request itself.
            request.extensions["timeout"] = self.timeout.as_dict()
            try:
                return await super().send(request, **kwargs)
            except httpx.TimeoutException:
                self.timed_out = True
                raise

    # follow_redirects mirrors the openai SDK's own default client.
    return _FailFastClient(timeout=timeout, follow_redirects=True)


def _ensure_valid_cwd():
    """Splunk's persistent REST handler can run with a cwd that no longer
    exists; httpx/httpcore transport setup then dies with FileNotFoundError on
    os.getcwd(). Pin cwd to SPLUNK_HOME (always present) when it's broken."""
    try:
        os.getcwd()
    except (FileNotFoundError, OSError):
        os.chdir(os.environ.get("SPLUNK_HOME") or "/opt/splunk")


def _fix_ssl_env():
    """splunkd sets SSL_CERT_FILE to a Splunk-internal path the handler can't
    load; httpx (trust_env=True) then dies in ssl.create_default_context with
    FileNotFoundError. Point it at the vendored certifi bundle (valid, public
    CA chain — Ark's TLS cert verifies against it)."""
    try:
        import certifi
        ca = certifi.where()
        if os.path.isfile(ca):
            os.environ["SSL_CERT_FILE"] = ca
            os.environ.pop("SSL_CERT_DIR", None)
    except Exception:
        os.environ.pop("SSL_CERT_FILE", None)
        os.environ.pop("SSL_CERT_DIR", None)


# The tool subprocess gets its per-turn settings (mask mode, vault, user, index
# whitelist, call cap, trace file, time anchor) through os.environ: splunklib.ai
# spawns it with env=dict(os.environ) and has no per-agent env. os.environ is
# process-global and the MCP server runs tool bodies in worker threads
# (ee.mcp_server._guard), so two concurrent agentic turns could hand each
# other's vault / user to their tools, or spawn one after the other popped the
# mask. One lock per process makes set env -> turn -> pop env a critical section.
# ponytail: serialises tools-on agentic turns within a process (REST handler
# processes run one request at a time anyway); give each turn its own env via
# a wrapped splunklib connect_local_mcp if MCP concurrency ever matters.
_TOOL_ENV_LOCK = threading.Lock()
TOOL_ENV_KEYS = ("RST_COPILOT_TOOL_TRACE", "RST_COPILOT_TOOL_MASK", "RST_COPILOT_TOOL_INDEXES",
                 "RST_COPILOT_TOOL_USER", "RST_COPILOT_TOOL_MAX", "RST_COPILOT_TOOL_VAULT",
                 "RST_COPILOT_TOOL_VAULT_KEY", "RST_COPILOT_TOOL_ANCHOR")


def agentic_chat_json(session_key, system, user, cfg, max_tokens=None, timeout_seconds=None,
                      thread_id=None, tools=False, mask_mode=None, user_name=None,
                      trace_out=None, anchor=None) -> dict:
    """Invoke the splunklib.ai Agent against Ark and return the parsed JSON
    object from the model's final message. Raises on any failure so the
    router can fall back to the requests path.

    When tools=True, the Agent is given the read-only local MCP tools defined
    in bin/tools.py (list_indexes / get_fields / run_spl) so it can probe the
    real schema and self-verify its SPL.

    ``trace_out`` (a list) is replaced in place with this turn's raw tool-call
    records — the caller shapes them with ui_trace(). ``anchor`` (ISO string,
    copilot_time_anchor) is the alert time run_spl holds its windows to."""
    _ensure_valid_cwd()
    copilot_bootstrap.setup_lib_path()
    _fix_ssl_env()
    from splunklib.ai import Agent, OpenAIModel
    from splunklib.ai.messages import HumanMessage
    from splunklib.ai.tool_settings import ToolSettings
    from splunklib import client
    from copilot_llm import _extract_first_json_object, _strip_code_fence, LLMError

    temperature = float(cfg.get("temperature", 0.1) or 0.1)
    extra_body = {}
    if max_tokens:
        extra_body["max_tokens"] = int(max_tokens)
    # provider 级推理强度覆盖（copilot_llm_reasoning）；OpenAIModel 只吃 extra_body，
    # 顶层键（reasoning_effort）也塞进去 —— 兼容网关按请求体取，SDK 不校验。
    import copilot_llm_reasoning as _rs
    extra_body.update(_rs.flatten(_rs.request_params(cfg["base_url"], cfg["model"], cfg.get("reasoning") or "off",
                                                    max_tokens)))

    # Per-request bound = [llm] timeout_seconds, like the requests engine. Without
    # it each model call ran with no timeout at all and a hung provider held
    # the turn for the whole wall-clock budget (measured 2026-10-08: ~129s before
    # failover). The client also fails fast once one call timed out, so the
    # openai SDK's own retries don't multiply the wait.
    http = _make_http_client(_request_timeout(cfg))
    model = OpenAIModel(
        model=cfg["model"],
        base_url=cfg["base_url"].rstrip("/"),
        api_key=cfg["api_key"],
        temperature=temperature,
        extra_body=extra_body or None,
        httpx_client=http,
    )
    service = client.connect(token=session_key, owner="nobody", app="rst_splunk_ai_copilot", timeout=60)
    tool_settings = ToolSettings(local=True, remote=None) if tools else ToolSettings(local=False, remote=None)
    # POC: reflection/planning off unless copilot.conf [agentic] enables them.
    feature_kwargs = _agentic_feature_kwargs(Agent)

    async def _run():
        async with http, Agent(model=model, system_prompt=system, service=service,
                               tool_settings=tool_settings, **feature_kwargs) as agent:
            resp = await agent.invoke([HumanMessage(content=user)])
            return resp.final_message.content

    # Hard wall-clock bound on the whole agent turn (model + tool subprocess
    # round-trips). Without it a hung MCP tool or a tool-call loop blocks the
    # request until Splunk/the browser gives up. On timeout we raise a retryable
    # LLMError so the router falls back to the requests engine + the breaker
    # counts it. Handlers pass their own budget (explain 150s, investigate 180s);
    # NL→SPL / detection get the agentic default below.
    eff_timeout = timeout_seconds or _agentic_int("budget_seconds", AGENTIC_DEFAULT_TIMEOUT)
    trace_path = vault_path = vault_key = vault = None
    locked = False
    prior_env = {}
    try:
        if tools:
            # Inside the try: nothing between acquire and the finally can leave
            # the lock held. Waiting counts against this turn's budget.
            t_wait = time.monotonic()
            locked = _TOOL_ENV_LOCK.acquire(timeout=eff_timeout)
            if not locked:
                raise LLMError("agentic engine busy: another turn holds the tool environment",
                               category="timeout", retryable=True)
            eff_timeout = max(1, eff_timeout - int(time.monotonic() - t_wait))
            # Restored afterwards, not just popped: the MCP server keeps its own
            # startup values (mask / whitelist / MAX=0) in os.environ for its
            # in-process read tools (ee.mcp_server._tool_env). A REST
            # handler has none, so restoring = popping there, as before.
            prior_env = {k: os.environ.get(k) for k in TOOL_ENV_KEYS}
            for k in TOOL_ENV_KEYS:
                os.environ.pop(k, None)
            # The tool subprocess reads these at import (splunklib spawns it with
            # env=dict(os.environ)): mask mode + index whitelist so what the
            # Agent pulls is redacted and stays inside the allowed indexes; the
            # analyst's username for session_memory (service connects as
            # "nobody"); the call cap; the alert-time anchor for run_spl's hint.
            os.environ["RST_COPILOT_TOOL_MASK"] = mask_mode or ""
            os.environ["RST_COPILOT_TOOL_INDEXES"] = _load_index_whitelist()
            os.environ["RST_COPILOT_TOOL_USER"] = user_name or ""
            os.environ["RST_COPILOT_TOOL_MAX"] = str(_agentic_int("max_tool_calls", AGENTIC_DEFAULT_MAX_TOOL_CALLS))
            if anchor:
                os.environ["RST_COPILOT_TOOL_ANCHOR"] = anchor
            # A per-turn temp file collects the tool-call trace we audit afterwards.
            fd, trace_path = tempfile.mkstemp(prefix="copilot_tooltrace_", suffix=".jsonl")
            os.close(fd)
            os.environ["RST_COPILOT_TOOL_TRACE"] = trace_path
            # Placeholder vault (copilot_masking.Vault, cloud/private): hand it to the tool
            # subprocess so its rows use the same tokens and it can restore them
            # before searching. If the hand-off can't be set up the tools fall back
            # to lossy masking — never to raw values.
            vault = copilot_masking.active_vault()
            if vault is not None and mask_mode in ("cloud", "private"):
                try:
                    vault_path, vault_key = vault.share()
                    os.environ["RST_COPILOT_TOOL_VAULT"] = vault_path
                    os.environ["RST_COPILOT_TOOL_VAULT_KEY"] = vault_key
                except Exception:
                    vault_path = vault_key = None
        content = _run_async(_run(), timeout=eff_timeout)
    except Exception as e:
        # However langchain / splunklib wrap it, a model call that hit the
        # per-request bound is a hung provider: ``provider_hung`` lets the router
        # fail over straight away instead of retrying this provider.
        if http.timed_out:
            err = LLMError(f"LLM request timed out after {_request_timeout(cfg)}s",
                           category="timeout", retryable=True)
            err.provider_hung = True
            raise err from e
        if isinstance(e, (asyncio.TimeoutError, TimeoutError)):
            raise LLMError(f"agentic engine timed out after {eff_timeout}s",
                           category="timeout", retryable=True) from e
        raise
    finally:
        try:
            # The tool subprocess has finished writing its trace by the time the turn
            # returns (or times out) — audit it, then clean up the per-turn temp file.
            if trace_path:
                from copilot_toolguard import read_trace
                calls = read_trace(trace_path)
                if trace_out is not None:
                    trace_out[:] = calls
                _emit_tool_trace(calls, mask_mode)
                try:
                    os.remove(trace_path)
                except Exception:
                    pass
                if vault_path:
                    # Learn the tokens the tools minted so the answer can be restored.
                    try:
                        vault.absorb(vault_path, vault_key)
                    except Exception:
                        pass  # unknown tokens just stay masked in the answer
                    try:
                        os.remove(vault_path)
                    except Exception:
                        pass
        finally:
            if locked:
                # LOAD-BEARING, not defense-in-depth. splunkd REUSES a pooled
                # handler process for later requests (measured,
                # scripts/probe_handler_concurrency.py: same pid and thread id
                # across 6 requests), and the MCP server runs several requests
                # at once in worker threads of ONE process. Anything left in
                # os.environ is seen by the next or a concurrent turn, so put
                # every key back as it was before releasing the lock.
                for _k, _v in prior_env.items():
                    if _v is None:
                        os.environ.pop(_k, None)
                    else:
                        os.environ[_k] = _v
                _TOOL_ENV_LOCK.release()
    # langchain 1.x AIMessage.content is list[ContentBlock] (e.g. TextBlock with
    # .text), not a plain string — use splunklib.ai's own helper when available,
    # fall back to a tolerant local extractor.
    try:
        from splunklib.ai.engines.langchain import _parse_content as _sli_parse_content
        text = _sli_parse_content(content) if content is not None else ""
    except Exception:
        if isinstance(content, str):
            text = content
        elif isinstance(content, list):
            parts = []
            for b in content:
                if isinstance(b, str):
                    parts.append(b)
                elif hasattr(b, "text"):
                    parts.append(b.text)
                elif isinstance(b, dict):
                    parts.append(b.get("text") or "")
            text = " ".join(p for p in parts if p)
        else:
            text = str(content) if content is not None else ""
    cleaned = _strip_code_fence(text).strip()
    import json
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        parsed = _extract_first_json_object(cleaned)
        if parsed is None:
            raise LLMError(f"agent did not return valid JSON: {cleaned[:300]}")
    # Handlers index the result as an object (result.get("spl") / .get("rule")).
    # A top-level array/scalar (a common LLM formatting slip) would otherwise
    # crash with AttributeError → 500. The requests engine guards this too; the
    # agentic engine is the DEFAULT path, so it must guard it as well.
    if not isinstance(parsed, dict):
        raise LLMError(f"agent returned a non-object JSON ({type(parsed).__name__})")
    return parsed


def _run_async(coro, timeout=None):
    """asyncio.run that tolerates an already-running loop (rare in handlers) and
    enforces an optional wall-clock timeout. Raises asyncio.TimeoutError when the
    coroutine exceeds ``timeout`` seconds (the inner coro is cancelled, which
    unwinds the Agent's ``async with`` cleanup)."""
    async def _runner():
        if timeout:
            return await asyncio.wait_for(coro, timeout)
        return await coro
    try:
        return asyncio.run(_runner())
    except RuntimeError:
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(_runner())
        finally:
            loop.close()
