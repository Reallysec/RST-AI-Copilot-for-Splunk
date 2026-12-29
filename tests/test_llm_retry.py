# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""LLM client retry/backoff + error classification + JSON extraction."""

import json

import pytest
import requests

import copilot_llm
from copilot_llm import LLMClient, LLMError, _classify_status


class FakeResp:
    def __init__(self, status=200, body=None, text="", headers=None):
        self.status_code = status
        self._body = body if body is not None else {
            "choices": [{"message": {"content": '{"spl": "search index=_internal"}'}}]
        }
        self.text = text or json.dumps(self._body)
        self.headers = headers or {}

    def json(self):
        return self._body


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    """Make backoff instant + count calls."""
    calls = {"n": 0}
    monkeypatch.setattr(copilot_llm.time, "sleep", lambda s: calls.__setitem__("n", calls["n"] + 1))
    return calls


def client(**kw):
    return LLMClient(base_url="http://x", api_key="k", model="m", **kw)


class TestClassifyStatus:
    def test_auth_not_retryable(self):
        assert _classify_status(401) == ("auth", False)
        assert _classify_status(403) == ("auth", False)

    def test_rate_limit_retryable(self):
        assert _classify_status(429) == ("rate_limit", True)

    def test_5xx_retryable(self):
        assert _classify_status(503) == ("server", True)

    def test_deterministic_4xx_is_config(self):
        # 400/404/413/422 = fixable misconfig (bad model/params/oversized), NOT an
        # outage. Must classify "config" so the router won't failover/trip breaker.
        for code in (400, 404, 413, 418, 422):
            assert _classify_status(code) == ("config", False), code


class TestRetry:
    def test_succeeds_after_one_retry(self, monkeypatch, no_sleep):
        seq = [FakeResp(status=429, headers={}), FakeResp(status=200)]
        monkeypatch.setattr(requests, "post", lambda *a, **k: seq.pop(0))
        out = client().chat_json("sys", "user")
        assert out == {"spl": "search index=_internal"}
        assert no_sleep["n"] == 1  # one backoff between the two attempts

    def test_persistent_503_exhausts_and_raises(self, monkeypatch, no_sleep):
        monkeypatch.setattr(requests, "post", lambda *a, **k: FakeResp(status=503, text="down"))
        with pytest.raises(LLMError) as ei:
            client(max_retries=3).chat_json("s", "u")
        assert ei.value.category == "server"
        assert ei.value.retryable is True
        assert no_sleep["n"] == 3  # 3 backoffs for 4 attempts

    def test_auth_fails_fast_no_retry(self, monkeypatch, no_sleep):
        monkeypatch.setattr(requests, "post", lambda *a, **k: FakeResp(status=401, text="nope"))
        with pytest.raises(LLMError) as ei:
            client().chat_json("s", "u")
        assert ei.value.category == "auth"
        assert ei.value.retryable is False
        assert no_sleep["n"] == 0

    def test_config_4xx_fails_fast_no_retry(self, monkeypatch, no_sleep):
        # a 400 must not burn retries (it's deterministic) and must surface as config
        monkeypatch.setattr(requests, "post", lambda *a, **k: FakeResp(status=400, text="bad model"))
        with pytest.raises(LLMError) as ei:
            client(max_retries=3).chat_json("s", "u")
        assert ei.value.category == "config"
        assert ei.value.retryable is False
        assert no_sleep["n"] == 0

    def test_transport_error_retried(self, monkeypatch, no_sleep):
        def boom(*a, **k):
            raise requests.ConnectionError("refused")
        monkeypatch.setattr(requests, "post", boom)
        with pytest.raises(LLMError) as ei:
            client(max_retries=2).chat_json("s", "u")
        assert ei.value.category == "transport"
        assert no_sleep["n"] == 2

    def test_timeout_classified(self, monkeypatch, no_sleep):
        def boom(*a, **k):
            raise requests.Timeout("slow")
        monkeypatch.setattr(requests, "post", boom)
        with pytest.raises(LLMError) as ei:
            client(max_retries=0).chat_json("s", "u")
        assert ei.value.category == "timeout"
        assert no_sleep["n"] == 0

    def test_read_timeout_not_retried(self, monkeypatch, no_sleep):
        calls = []

        def slow(*a, **k):
            calls.append(k["timeout"])
            raise requests.ReadTimeout("slow")
        monkeypatch.setattr(requests, "post", slow)
        with pytest.raises(LLMError) as ei:
            client(max_retries=3, timeout_seconds=180).chat_json("s", "u")
        assert ei.value.category == "timeout"
        assert len(calls) == 1 and no_sleep["n"] == 0

    def test_connect_timeout_retried_once(self, monkeypatch, no_sleep):
        calls = []

        def unreachable(*a, **k):
            calls.append(1)
            raise requests.ConnectTimeout("no route")
        monkeypatch.setattr(requests, "post", unreachable)
        with pytest.raises(LLMError) as ei:
            client(max_retries=3).chat_json("s", "u")
        assert ei.value.category == "timeout"
        assert len(calls) == 2

    def test_wall_clock_capped_at_1_5x_timeout(self, monkeypatch):
        clock = {"t": 0.0}
        timeouts = []
        monkeypatch.setattr(copilot_llm.time, "monotonic", lambda: clock["t"])
        monkeypatch.setattr(copilot_llm.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s))

        def hung_then_503(*a, **k):
            timeouts.append(k["timeout"])
            clock["t"] += k["timeout"]
            return FakeResp(status=503, text="down")
        monkeypatch.setattr(requests, "post", hung_then_503)
        with pytest.raises(LLMError) as ei:
            client(max_retries=3, timeout_seconds=10).chat_json("s", "u")
        assert ei.value.category == "server"
        assert timeouts == [10, 4]  # 2nd attempt clamped to the 15s budget
        assert clock["t"] <= 15

    def test_retry_after_header_respected(self, monkeypatch, no_sleep):
        slept = []
        monkeypatch.setattr(copilot_llm.time, "sleep", lambda s: slept.append(s))
        seq = [FakeResp(status=429, headers={"Retry-After": "5"}), FakeResp(status=200)]
        monkeypatch.setattr(requests, "post", lambda *a, **k: seq.pop(0))
        client().chat_json("s", "u")
        assert slept and slept[0] >= 5


class TestJsonExtraction:
    def test_strips_code_fence(self, monkeypatch, no_sleep):
        body = {"choices": [{"message": {"content": '```json\n{"a": 1}\n```'}}]}
        monkeypatch.setattr(requests, "post", lambda *a, **k: FakeResp(body=body))
        assert client().chat_json("s", "u") == {"a": 1}

    def test_extracts_embedded_object(self, monkeypatch, no_sleep):
        body = {"choices": [{"message": {"content": 'noise {"a": 2} trailing'}}]}
        monkeypatch.setattr(requests, "post", lambda *a, **k: FakeResp(body=body))
        assert client().chat_json("s", "u") == {"a": 2}

    def test_bad_json_raises_classified(self, monkeypatch, no_sleep):
        body = {"choices": [{"message": {"content": "totally not json"}}]}
        monkeypatch.setattr(requests, "post", lambda *a, **k: FakeResp(body=body))
        with pytest.raises(LLMError) as ei:
            client().chat_json("s", "u")
        assert ei.value.category == "bad_json"

    @pytest.mark.parametrize("content", [None, "", '{"spl": "search index=main | rex \\"(?<u>'])
    def test_length_cutoff_raises_truncated(self, monkeypatch, no_sleep, content):
        # Reasoning model spent max_tokens: empty content, or JSON cut mid-string.
        body = {"choices": [{"message": {"content": content}, "finish_reason": "length"}]}
        monkeypatch.setattr(requests, "post", lambda *a, **k: FakeResp(body=body))
        with pytest.raises(LLMError) as ei:
            client(max_tokens=1024).chat_json("s", "u")
        assert ei.value.category == "truncated"
        assert "max_tokens=2048" in str(ei.value)  # after the one retry with twice the room

    def test_truncated_output_is_retried_once_with_more_room(self, monkeypatch, no_sleep):
        cut = {"choices": [{"message": {"content": ""}, "finish_reason": "length"}],
               "usage": {"prompt_tokens": 10, "completion_tokens": 100}}
        whole = {"choices": [{"message": {"content": '{"a": 1}'}}],
                 "usage": {"prompt_tokens": 10, "completion_tokens": 120}}
        sent, replies = [], [FakeResp(body=cut), FakeResp(body=whole)]
        monkeypatch.setattr(requests, "post", lambda *a, **k: sent.append(k["json"]["max_tokens"]) or replies.pop(0))
        c = client(max_tokens=1024)
        assert c.chat_json("s", "u") == {"a": 1} and sent == [1024, 2048]
        assert c.last_usage["total_tokens"] == 240  # both calls are billed

        # A model that allows no more: the advice about truncation, not its HTTP 400.
        replies[:] = [FakeResp(body=cut), FakeResp(status=400, body={"error": "max_tokens too large"})]
        with pytest.raises(LLMError) as ei:
            c.chat_json("s", "u")
        assert ei.value.category == "truncated"

        # An outage on the retry stays an outage, so the router can fail over.
        def down(*a, **k):
            if replies:
                return replies.pop(0)
            raise requests.Timeout()
        replies[:] = [FakeResp(body=cut)]
        monkeypatch.setattr(requests, "post", down)
        with pytest.raises(LLMError) as ei:
            c.chat_json("s", "u")
        assert ei.value.category == "timeout"

    @pytest.mark.parametrize("base_url,model,can_off", [
        ("https://ark.cn-beijing.volces.com/api/v3", "doubao-seed-2-1-pro", True),
        ("https://api.minimaxi.com/v1", "MiniMax-M3", False),
        ("https://api.deepseek.com", "deepseek-reasoner", False),
        ("https://api.synthetic.new/openai/v1", "hf:moonshotai/Kimi-K3.1-Pro", False),
        ("https://api.synthetic.new/openai/v1", "syn:large:vision", False),
    ])
    def test_truncation_advice_follows_whether_thinking_can_be_turned_off(self, monkeypatch, no_sleep, base_url, model, can_off):
        body = {"choices": [{"message": {"content": "<think>still thinking"}, "finish_reason": "length"}]}
        monkeypatch.setattr(requests, "post", lambda *a, **k: FakeResp(body=body))
        with pytest.raises(LLMError) as ei:
            LLMClient(base_url=base_url, api_key="k", model=model).chat_json("s", "u")
        msg = str(ei.value)
        assert ei.value.category == "truncated" and "finish_reason=length" in msg
        assert ("Thinking mode to Off" in msg) is can_off
        assert ("cannot be switched off" in msg) is (not can_off)

    def test_empty_answer_is_retried_whatever_finish_reason_says(self, monkeypatch, no_sleep):
        # Seen with Kimi: thinking used the whole budget, yet not reported as "length".
        empty = {"choices": [{"message": {"content": "", "reasoning": "hmm"}, "finish_reason": "stop"}]}
        whole = {"choices": [{"message": {"content": '{"a": 1}'}}]}
        sent, replies = [], [FakeResp(body=empty), FakeResp(body=whole)]
        monkeypatch.setattr(requests, "post", lambda *a, **k: sent.append(k["json"]["max_tokens"]) or replies.pop(0))
        assert client(max_tokens=1024).chat_json("s", "u") == {"a": 1} and sent == [1024, 2048]

        # Blocked by the provider: more room does not help, so no second call.
        blocked = {"choices": [{"message": {"content": None}, "finish_reason": "content_filter"}]}
        replies[:] = [FakeResp(body=blocked)]
        with pytest.raises(LLMError) as ei:
            client(max_tokens=1024).chat_json("s", "u")
        assert ei.value.category == "bad_json" and not replies

    def test_length_with_complete_json_still_parses(self, monkeypatch, no_sleep):
        body = {"choices": [{"message": {"content": '{"a": 3}'}, "finish_reason": "length"}]}
        monkeypatch.setattr(requests, "post", lambda *a, **k: FakeResp(body=body))
        assert client().chat_json("s", "u") == {"a": 3}


class TestConfig:
    def test_missing_api_key_raises_config(self):
        with pytest.raises(LLMError) as ei:
            LLMClient(base_url="http://x", api_key="", model="m")
        assert ei.value.category == "config"
