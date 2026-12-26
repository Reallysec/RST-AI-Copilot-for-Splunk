# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""SPL explain + optimize core — shared by `| splexplain` and copilot_explain
op=explain_spl. Pure function over the router; no Splunk handler types here so
the search command and the REST handler stay byte-identical in behaviour."""
from __future__ import annotations

import logging

logger = logging.getLogger(__name__)

MAX_SPL_LEN = 6000


def explain_spl(session_key: str, spl: str, user: str, lang: str | None = None,
                with_schema: bool = True, runtime_stats: dict | None = None) -> tuple[dict, str, dict | None]:
    """(result, engine, usage). Raises LLMError. `result` follows
    SPL_EXPLAIN_SYSTEM_PROMPT: summary / steps / risks / optimized_spl / why /
    equivalent / estimated_gain. The optimized SPL is re-checked read-only here
    so a hallucinated `| delete` can never reach the caller."""
    import copilot_router
    from copilot_config import get_masking_mode, load_llm_config
    from copilot_preview import is_read_only
    from copilot_prompts import (SPL_EXPLAIN_SYSTEM_PROMPT, build_spl_explain_prompt,
                                 resolve_language, with_language)
    from copilot_schema import build_schema_context
    from copilot_toolguard import spl_indexes

    spl = (spl or "").strip()[:MAX_SPL_LEN]
    mask_mode = get_masking_mode(session_key)
    schema = ""
    if with_schema:
        # Scope the schema hint to the indexes the SPL names (an unscoped
        # `index=*` query gets the overview) — the optimizer needs real field
        # names to suggest tstats / early filters.
        idx = next(iter(spl_indexes(spl) - {"*"}), None)
        try:
            schema = build_schema_context(session_key, index=idx, mask_mode=mask_mode, user=user)
        except Exception as e:  # noqa: BLE001
            logger.warning("schema fetch failed (non-fatal): %s", e)
    cfg = load_llm_config(session_key)
    from copilot_toolguard import SPL_TIME_NOTE
    system = with_language(SPL_EXPLAIN_SYSTEM_PROMPT + SPL_TIME_NOTE,
                           resolve_language(cfg.get("response_language"), lang))
    # Advisor path: measured run-time evidence (from _audit) rides along with
    # the schema so the optimizer targets what is actually slow.
    if runtime_stats and any(runtime_stats.values()):
        from copilot_prompts import SPL_ADVISOR_STATS
        schema = (schema or "") + "\n" + SPL_ADVISOR_STATS.format(
            runs=runtime_stats.get("runs") or "?", total_s=runtime_stats.get("total_s") or "?",
            eff=runtime_stats.get("scan_efficiency") or "?")
    # A generated query (NL→SPL, detection) carries real values restored from
    # cloud placeholders: its literals are masked like any other data headed for
    # the LLM, and restored in the rewrite (copilot_masking.Vault).
    from copilot_masking import begin_vault, end_vault, mask_spl, unresolved_mark
    vault = begin_vault(mask_mode)
    try:
        result, engine, usage = copilot_router.chat_json(
            session_key, system, build_spl_explain_prompt(mask_spl(spl, mask_mode), schema or None), cfg,
            max_tokens=4096, timeout_seconds=120, mask_mode=mask_mode, user_name=user)
        if vault:
            result = vault.unmask_obj(result, unresolved_mark(resolve_language(cfg.get("response_language"), lang)))
    finally:
        end_vault()  # pooled handler processes are reused across requests
    opt = result.get("optimized_spl") or ""
    ok, reason = is_read_only(opt) if opt else (True, "")
    if not ok:
        result["optimized_spl"] = spl
        result["why"] = [f"改写被只读闸拒绝（{reason}），保留原 SPL"]
        result["equivalent"] = True
        result["estimated_gain"] = "none"
    return result, engine, usage


def demo() -> None:
    """Self-check without Splunk: the read-only re-check must neutralise a bad rewrite."""
    import sys
    import types
    import copilot_preview

    fake_router = types.SimpleNamespace(chat_json=lambda *a, **k: (
        {"summary": "s", "optimized_spl": "index=x | delete", "why": ["x"], "equivalent": True,
         "estimated_gain": "high"}, "requests", None))
    fake_cfg = types.SimpleNamespace(get_masking_mode=lambda sk: "cloud",
                                     load_llm_config=lambda sk: {"response_language": "auto"})
    fake_schema = types.SimpleNamespace(build_schema_context=lambda *a, **k: "")
    saved = {n: sys.modules.get(n) for n in ("copilot_router", "copilot_config", "copilot_schema")}
    sys.modules.update({"copilot_router": fake_router, "copilot_config": fake_cfg,
                        "copilot_schema": fake_schema})
    try:
        r, _, _ = explain_spl("sk", "index=x | stats count", "u", with_schema=False)
    finally:
        for n, m in saved.items():
            if m is None:
                sys.modules.pop(n, None)
            else:
                sys.modules[n] = m
    assert r["optimized_spl"] == "index=x | stats count" and r["estimated_gain"] == "none", r
    assert copilot_preview.is_read_only("index=x | delete")[0] is False
    print("copilot_splexplain demo ok")


if __name__ == "__main__":
    demo()
