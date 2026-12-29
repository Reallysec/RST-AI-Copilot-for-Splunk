# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""推理强度（「思考模式」）—— provider 级覆盖，按供应商翻译成各家的参数。

搬自 Elastic 版 `backend/llm_reasoning.py`，只留 Splunk 版用到的一半：Elastic 版还有调用方按
任务给的三档意图（none/low/high），本仓所有调用都走 `copilot_router.chat_json`
不带意图，所以只有 provider 上那个覆盖开关：
    auto  不发参数，模型按自己的默认来（默认）
    off / low / high  这台 provider 一律这一档
存在 copilot.conf `[llm] reasoning=` / `[llm_provider:<id>] reasoning=`。

为什么值得有：豆包 / o-系 / Qwen3 / Claude 默认先推理再作答，NL→SPL 这种有明确
输出格式的活等 30 秒思考换不来准确率；反过来客户接的私有模型「就是要最准」也
要能一律开高。翻译表只对认识的家族发参数，认不出来什么都不发 —— 发错参数被
400 比慢更糟。

`params_for` 返回的是 chat.completions 请求体的额外键（requests 路径直接合进
payload）；`extra_body` 一层是给 OpenAI SDK 风格的调用（agentic 路径的
OpenAIModel）用的，`flatten()` 把它摊平给 requests 路径。
"""
from __future__ import annotations

import re
from typing import Any

PROVIDER_MODES: tuple[str, ...] = ("auto", "off", "low", "high")
# 默认关：本产品每次调用都是定格式 JSON 输出，思考换不来准确率，只换来 5 倍时延
# （ark-code-latest 实测 29s → 5.8s）。要最准的客户在 AI 配置页调 high。
DEFAULT_MODE = "off"

# 只有这些 OpenAI 模型认 reasoning_effort；gpt-4o / gpt-4.1 收到会 400。
_OPENAI_REASONING_MODEL = re.compile(r"^(o[1-9]|gpt-5)")


def normalize_mode(value: Any) -> str:
    v = str(value or DEFAULT_MODE).strip().lower()
    return v if v in PROVIDER_MODES else DEFAULT_MODE


def resolve(provider_mode: str) -> str | None:
    """provider 覆盖 → none/low/high，auto → None（不发参数）。"""
    mode = normalize_mode(provider_mode)
    if mode == "off":
        return "none"
    if mode in ("low", "high"):
        return mode
    return None


def detect_family(base_url: str, model: str) -> str:
    """按 base_url / 模型名猜供应商家族。猜不出来 → unknown（不发任何参数）。"""
    u = (base_url or "").lower()
    m = (model or "").lower()
    # 方舟（volces）上挂着第三方模型：kimi / deepseek / glm / minimax 收到豆包的
    # `thinking` 参数直接 400 InvalidParameter（2026-09-18 实测），所以家族按模型名
    # 定，base_url 只在模型名认不出时兜底。
    if m.startswith(("doubao", "seed-")):
        return "ark"
    # synthetic.new 上的 Kimi（模型名形如 hf:moonshotai/Kimi-…）认 reasoning_effort，
    # 但关不掉思考：不发时 4096 的额度会全花在思考上，正文为空（2026-12-29 实测 3/3）。
    # 别名 syn:large:vision 现在也转到它（2026-12-30 实测）；其他 syn: 别名是别家模型，没测过不发。
    if "synthetic.new" in u and ("kimi" in m or m == "syn:large:vision"):
        return "synthetic"
    # `ark-code-latest` 和同族的 `ark-*` 是方舟**编程端点的 Auto 路由别名**：一次
    # 请求可能落到 kimi / glm / minimax / deepseek 任意一家，而它们收到豆包的
    # `thinking` 直接 400 InvalidParameter（2026-09-22 实测）。Auto 后面是谁不可知，
    # 所以一律不发思考参数。
    if m.startswith(("kimi", "glm", "minimax", "ark-")):
        return "unknown"
    if "deepseek" in u or m.startswith("deepseek"):
        return "deepseek"
    if "volces.com" in u or "volcengine" in u:
        return "ark"
    if "dashscope" in u or "aliyuncs" in u or m.startswith(("qwen", "qwq")):
        return "dashscope"
    if "anthropic" in u or m.startswith("claude"):
        return "anthropic"
    if "generativelanguage.googleapis" in u or m.startswith("gemini"):
        return "gemini"
    if "openrouter" in u:
        return "openrouter"
    if "api.openai.com" in u or _OPENAI_REASONING_MODEL.match(m):
        return "openai"
    return "unknown"


def params_for(family: str, model: str, level: str) -> dict[str, Any]:
    """把一档翻成请求的额外 kwargs。空 dict = 这家表达不了，按模型默认。"""
    m = (model or "").lower()
    if family == "ark":
        # 豆包只有开 / 关。「low」的意思是「别多想」，二选一时落在关。
        if level == "high":
            return {"extra_body": {"thinking": {"type": "enabled"}}}
        return {"extra_body": {"thinking": {"type": "disabled"}}}
    if family == "openai":
        if not _OPENAI_REASONING_MODEL.match(m):
            return {}
        return {"reasoning_effort": {"none": "minimal", "low": "low", "high": "high"}[level]}
    if family == "dashscope":
        return {"extra_body": {"enable_thinking": level != "none"}}
    if family == "anthropic":
        if level == "none":
            return {"extra_body": {"thinking": {"type": "disabled"}}}
        budget = 1024 if level == "low" else 8192
        return {"extra_body": {"thinking": {"type": "enabled", "budget_tokens": budget}}}
    if family in ("gemini", "synthetic"):
        # 只认 low / medium / high；关不掉，none 退成 low。
        return {"reasoning_effort": "low" if level in ("none", "low") else "high"}
    if family == "openrouter":
        if level == "none":
            return {"extra_body": {"reasoning": {"enabled": False}}}
        return {"extra_body": {"reasoning": {"effort": level}}}
    # deepseek：思考与否由模型名决定（deepseek-chat / deepseek-reasoner），没有参数。
    return {}


def can_turn_off(base_url: str, model: str) -> bool:
    """Whether Thinking mode = Off sends anything this provider honours. MiniMax,
    Kimi, GLM, DeepSeek and unknown endpoints get no parameter, so the setting
    cannot stop them thinking; a truncation error should not send the user there."""
    family = detect_family(base_url, model)
    return family != "synthetic" and bool(params_for(family, model, "none"))


def request_params(base_url: str, model: str, provider_mode: str,
                   max_tokens: int | None = None) -> dict[str, Any]:
    """provider 配置 → 该 provider 每次请求要附的额外参数（SDK 形状，含 extra_body）。"""
    level = resolve(provider_mode)
    if level is None:
        return {}
    params = params_for(detect_family(base_url, model), model, level)
    thinking = (params.get("extra_body") or {}).get("thinking") or {}
    if max_tokens and "budget_tokens" in thinking:
        # Anthropic 要求 1024 <= budget_tokens < max_tokens，否则 400。思考最多占一半，
        # 给答案留另一半；一半都不到 1024 就只能关掉思考。
        budget = min(thinking["budget_tokens"], int(max_tokens) // 2)
        thinking = {"type": "enabled", "budget_tokens": budget} if budget >= 1024 else {"type": "disabled"}
        params = {**params, "extra_body": {**params["extra_body"], "thinking": thinking}}
    return params


def flatten(params: dict[str, Any]) -> dict[str, Any]:
    """SDK 形状 → 原始 JSON 请求体的键（extra_body 摊平到顶层）。"""
    out = {k: v for k, v in params.items() if k != "extra_body"}
    out.update(params.get("extra_body") or {})
    return out


def demo() -> None:
    assert resolve("auto") is None and resolve("off") == "none" and resolve("HIGH") == "high"
    # `ark-code-latest` is the coding endpoint's Auto alias — whatever it routes
    # to may reject `thinking`, so it is deliberately NOT the doubao family.
    assert detect_family("https://ark.cn-beijing.volces.com/api/coding/v3", "ark-code-latest") == "unknown"
    assert flatten(request_params("https://ark.cn-beijing.volces.com/api/v3", "doubao-x", "off")) == {
        "thinking": {"type": "disabled"}}
    assert request_params("https://api.openai.com/v1", "gpt-4o", "high") == {}  # 4o 不认 → 不发
    assert request_params("https://api.openai.com/v1", "gpt-5", "low") == {"reasoning_effort": "low"}
    assert request_params("https://x.example/v1", "mystery", "high") == {}
    assert request_params("https://ark.cn-beijing.volces.com/api/v3", "doubao-x", "auto") == {}
    # 方舟上的第三方模型不认 thinking（400），一律不发；deepseek 走自家（也不发）
    ark = "https://ark.cn-beijing.volces.com/api/coding/v3"
    for m in ("kimi-k2.7-code", "glm-5.3", "minimax-m3", "deepseek-v4-flash", "ark-code-latest"):
        assert request_params(ark, m, "off") == {}, m
    assert detect_family(ark, "doubao-seed-2.1-turbo") == "ark" and detect_family(ark, "seed-1") == "ark"
    assert normalize_mode("") == "off" and normalize_mode("bogus") == "off"
    claude = "https://api.anthropic.com/v1"
    assert flatten(request_params(claude, "claude-x", "high", max_tokens=4096)) == {
        "thinking": {"type": "enabled", "budget_tokens": 2048}}
    assert flatten(request_params(claude, "claude-x", "high", max_tokens=1024)) == {
        "thinking": {"type": "disabled"}}
    assert flatten(request_params(claude, "claude-x", "high", max_tokens=32000)) == {
        "thinking": {"type": "enabled", "budget_tokens": 8192}}
    syn, kimi = "https://api.synthetic.new/openai/v1", "hf:moonshotai/Kimi-K3.1-Pro"
    assert request_params(syn, kimi, "off") == request_params(syn, kimi, "low") == {"reasoning_effort": "low"}
    assert request_params(syn, kimi, "high") == {"reasoning_effort": "high"}
    assert request_params(syn, kimi, "auto") == {} and not can_turn_off(syn, kimi)
    assert request_params(syn, "syn:large:vision", "off") == {"reasoning_effort": "low"}  # 转到 Kimi 的别名
    assert not can_turn_off(syn, "syn:large:vision")
    for m in ("hf:other/model", "syn:large:text", "syn:small:vision"):
        assert request_params(syn, m, "off") == {}, m  # 没测过的模型不发
    print("copilot_llm_reasoning demo ok")


if __name__ == "__main__":
    demo()
