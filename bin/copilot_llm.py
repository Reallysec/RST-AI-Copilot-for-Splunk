# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""LLM client. v0.1 uses requests directly against the Ark OpenAI-compatible
endpoint. Will be replaced with splunklib.ai.Agent in v0.2 once the
agentic pipeline (multi-turn, tool calling, structured output) lands."""

from __future__ import annotations

import json
import logging
import re
import time
from typing import TYPE_CHECKING, Any
from copilot_coded import CodedError

if TYPE_CHECKING:
    # Annotation-only. `requests` is imported INSIDE _post_with_retry on purpose:
    # copilot_router imports this module just for LLMError ("requests-only, no
    # splunk import"), and that must not require requests to be installed. But
    # the `-> requests.Response` annotation still referenced a name that existed
    # nowhere at module scope — harmless under `from __future__ import
    # annotations`, yet it breaks typing.get_type_hints() and reads as a bug.
    import requests

logger = logging.getLogger(__name__)

# HTTP statuses worth retrying: rate-limit + transient gateway/server errors.
_RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})
# Backoff schedule (seconds) between attempts. len()+1 == total attempts.
_BACKOFF_SCHEDULE = (1.0, 2.0, 4.0)
# Wall-clock cap for one request, all attempts and backoffs included, as a
# multiple of timeout_seconds. Without it a hung provider held an investigate
# call (timeout 180s) for ~12 minutes: 4 attempts x 180s + backoff.
_WALL_FACTOR = 1.5
# Connect timeouts are retried at most this many times; read timeouts never
# (the provider got the request and is just slow — it won't get faster).
_CONNECT_TIMEOUT_RETRIES = 1


class LLMError(Exception):
    """LLM failure. Carries a machine-readable ``category`` and optional HTTP
    ``status_code`` so callers (and the UI) can give actionable guidance and
    decide whether a retry is sensible.

    category ∈ {auth, rate_limit, server, timeout, transport, bad_response,
                bad_json, truncated, config}
    """

    def __init__(self, message, category="server", status_code=None, retryable=False):
        super().__init__(message)
        self.category = category
        self.status_code = status_code
        self.retryable = retryable


class CodedLLMError(CodedError, LLMError):
    """An LLMError whose message comes from the code table, so the UI can
    translate it. `except LLMError` still catches it; str() is the zh text."""

    def __init__(self, code, *, category="server", retryable=False, status_code=None, **params):
        CodedError.__init__(self, code, **params)
        self.category = category
        self.status_code = status_code
        self.retryable = retryable


def _classify_status(status_code: int) -> tuple[str, bool]:
    """Map an HTTP status to (category, retryable)."""
    if status_code in (401, 403):
        return "auth", False
    if status_code == 429:
        return "rate_limit", True
    if status_code in _RETRYABLE_STATUS:
        return "server", True
    if 400 <= status_code < 500:
        # Deterministic client error (400/404/413/422, bad model name/params/oversized
        # request). Not a provider outage — classify as "config" so the router does
        # NOT failover/trip the breaker and mask a fixable misconfiguration.
        return "config", False
    return "server", False


class LLMClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        model: str,
        timeout_seconds: int = 60,
        max_tokens: int = 1024,
        temperature: float = 0.1,
        max_retries: int = len(_BACKOFF_SCHEDULE),
        reasoning: str = "off",
    ):
        if not api_key:
            raise LLMError(
                "LLM api_key is not configured. Set it in local/copilot.conf [llm] api_key=...",
                category="config",
            )
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout_seconds = timeout_seconds
        self.max_tokens = max_tokens
        self.temperature = temperature
        self.max_retries = max(0, int(max_retries))
        # provider 级推理强度覆盖 → 每次 chat 附的额外请求键（auto = 空）。
        import copilot_llm_reasoning as _rs
        self.reasoning_params = _rs.flatten(_rs.request_params(base_url, model, reasoning, max_tokens))
        # Token usage from the most recent chat_json call (provider `usage`
        # block), or None. Read by the router so handlers can audit cost.
        self.last_usage = None

    def _headers(self) -> dict:
        return {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

    def _post_with_retry(self, payload: dict, timeout: int) -> requests.Response:
        """POST to the chat endpoint, retrying transient failures (429/5xx and
        transport errors) with exponential backoff. Honors a ``Retry-After``
        header when the provider sends one on a 429. A read timeout is not
        retried, a connect timeout at most once, and the whole call is capped
        at ``timeout * _WALL_FACTOR`` seconds."""
        import requests
        url = f"{self.base_url}/chat/completions"
        deadline = time.monotonic() + timeout * _WALL_FACTOR
        connect_retries = 0
        last_err: LLMError | None = None
        for attempt in range(self.max_retries + 1):
            retry_after = None
            remaining = deadline - time.monotonic()
            if attempt and remaining < 1:
                break
            try:
                r = requests.post(url, headers=self._headers(), json=payload,
                                  timeout=max(1.0, min(timeout, remaining)))
            except requests.ConnectTimeout:
                last_err = LLMError(f"LLM connect timed out after {timeout}s",
                                    category="timeout", retryable=True)
                connect_retries += 1
                if connect_retries > _CONNECT_TIMEOUT_RETRIES:
                    raise last_err
            except requests.Timeout:
                raise LLMError(f"LLM timed out after {timeout}s", category="timeout", retryable=True)
            except requests.RequestException as e:
                last_err = LLMError(f"LLM transport error: {e}", category="transport", retryable=True)
            else:
                if r.status_code == 200:
                    return r
                category, retryable = _classify_status(r.status_code)
                last_err = LLMError(
                    f"LLM HTTP {r.status_code}: {r.text[:300]}",
                    category=category, status_code=r.status_code, retryable=retryable,
                )
                if not retryable:
                    raise last_err
                retry_after = r.headers.get("Retry-After")

            if attempt < self.max_retries:
                delay = _BACKOFF_SCHEDULE[min(attempt, len(_BACKOFF_SCHEDULE) - 1)]
                # Respect a sane Retry-After header on rate limits when present.
                if retry_after:
                    try:
                        delay = max(delay, min(float(retry_after), 30.0))
                    except (TypeError, ValueError):
                        pass
                if time.monotonic() + delay >= deadline:
                    break
                logger.warning("LLM attempt %d/%d failed (%s); retrying in %.0fs",
                               attempt + 1, self.max_retries + 1, last_err.category, delay)
                time.sleep(delay)
        raise last_err  # exhausted retries or the wall-clock cap

    def ping(self) -> None:
        """Minimal round-trip to validate base_url / api_key / model. Raises
        LLMError on any failure; returns None on success."""
        payload = {
            "model": self.model,
            "messages": [{"role": "user", "content": "ping"}],
            "max_tokens": 1,
            "temperature": 0,
            "stream": False,
        }
        self._post_with_retry(payload, timeout=min(self.timeout_seconds, 30))

    def chat_json(self, system: str, user: str) -> dict[str, Any]:
        try:
            return self._chat_json(system, user, self.max_tokens)
        except LLMError as e:
            if e.category != "truncated":
                raise
            # How long a model thinks varies from run to run: the same request
            # usually fits with more room (seen in about 1 of 25 investigations).
            logger.warning("LLM output truncated at max_tokens=%d; retrying once with twice that", self.max_tokens)
            spent = self.last_usage
            try:
                result = self._chat_json(system, user, self.max_tokens * 2)
            except LLMError as again:
                if again.status_code in (400, 413, 422):
                    raise e from again  # the model allows no larger max_tokens
                raise  # still truncated, or a real outage the router must see
            if spent and self.last_usage:
                self.last_usage = {k: v + spent.get(k, 0) for k, v in self.last_usage.items()}
            return result

    def _chat_json(self, system: str, user: str, max_tokens: int) -> dict[str, Any]:
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "max_tokens": max_tokens,
            "temperature": self.temperature,
            "stream": False,
            **self.reasoning_params,
        }
        r = self._post_with_retry(payload, timeout=self.timeout_seconds)
        try:
            body = r.json()
            content = body["choices"][0]["message"]["content"]
            finish_reason = body["choices"][0].get("finish_reason")
        except (ValueError, KeyError, IndexError) as e:
            raise LLMError(f"LLM bad response shape: {e}: {r.text[:500]}", category="bad_response") from e
        self.last_usage = _extract_usage(body)

        cleaned = _strip_code_fence(content or "").strip()
        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as e:
            parsed = _extract_first_json_object(cleaned)
            # Some gateways report another finish_reason when thinking used up the
            # budget; an empty answer is the same failure and deserves the same retry.
            empty = not cleaned and finish_reason != "content_filter"
            if parsed is None and (finish_reason == "length" or empty):
                # Reasoning models can spend the whole budget before (or midway
                # through) the JSON — say so instead of a bare "invalid JSON".
                import copilot_llm_reasoning as _rs
                advice = ("set Thinking mode to Off in AI settings, or use a non-reasoning model"
                          if _rs.can_turn_off(self.base_url, self.model) else
                          "this model's thinking cannot be switched off: use a non-reasoning model, "
                          "or send less at once")
                raise LLMError(
                    f"LLM output truncated at max_tokens={max_tokens} (finish_reason={finish_reason}); {advice}",
                    category="truncated",
                ) from e
            if parsed is None:
                raise LLMError(
                    f"LLM did not return valid JSON: {e}: {cleaned[:300]}", category="bad_json"
                ) from e
        # Handlers all index the result as an object; a top-level array/scalar
        # would otherwise crash with AttributeError (500). Reject it cleanly.
        if not isinstance(parsed, dict):
            raise LLMError(
                f"LLM returned a non-object JSON ({type(parsed).__name__})", category="bad_json"
            )
        return parsed


def _extract_usage(body: dict) -> dict | None:
    """Pull the OpenAI-style token usage block, normalized. Returns None when
    the provider omits it."""
    u = body.get("usage") if isinstance(body, dict) else None
    if not isinstance(u, dict):
        return None
    def _i(v):
        try:
            return int(v)
        except (TypeError, ValueError):
            return 0
    return {
        "prompt_tokens": _i(u.get("prompt_tokens")),
        "completion_tokens": _i(u.get("completion_tokens")),
        "total_tokens": _i(u.get("total_tokens")) or (_i(u.get("prompt_tokens")) + _i(u.get("completion_tokens"))),
    }


_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE | re.MULTILINE)


def _strip_code_fence(s: str) -> str:
    return _FENCE_RE.sub("", s)


def _python_literal_object(s: str) -> dict | None:
    """Last resort for a model that answers with a Python dict repr
    (`{'clusters': [...], 'x': True, 'y': None}`) instead of JSON — seen from
    ark/doubao with thinking disabled on the agentic triage path. literal_eval
    only accepts literals, so untrusted model text cannot execute anything."""
    import ast
    s = s.strip()
    if not s.startswith("{"):
        return None
    try:
        v = ast.literal_eval(s)
    except (ValueError, SyntaxError, MemoryError, RecursionError):
        return None
    return v if isinstance(v, dict) else None


def _extract_first_json_object(s: str) -> dict | None:
    depth = 0
    start = -1
    in_str = False
    esc = False
    for i, ch in enumerate(s):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and start >= 0:
                candidate = s[start:i + 1]
                try:
                    return json.loads(candidate)
                except json.JSONDecodeError:
                    pass
                try:
                    return json.loads(_repair_escapes(candidate))
                except json.JSONDecodeError:
                    start = -1
    return _python_literal_object(s)


def _repair_escapes(s: str) -> str:
    r"""Models put SPL regex into JSON strings unescaped (a rex `\S+` arrives as
    `\S`, not `\\S`), which json rejects as an invalid escape. Walk escape PAIRS
    left to right so an already-valid `\\S` stays as it is; only a backslash
    before a non-JSON-escape character is doubled."""
    return re.sub(r"\\(.)", lambda m: m.group(0) if m.group(1) in '"\\/bfnrtu' else "\\\\" + m.group(1),
                  s, flags=re.DOTALL)
