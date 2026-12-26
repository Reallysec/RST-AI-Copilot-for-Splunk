# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Detection Rule Copilot handler. NL detection intent → a Splunk scheduled
saved-search rule (SPL + schedule + trigger + severity + MITRE). Generation
only — the operator reviews and deploys; we never create the saved search.
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_detection."""

import json
import logging
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_bootstrap
import copilot_base
from copilot_api_errors import ApiError
import copilot_router
from copilot_audit import record as audit_record
from copilot_config import agentic_tools_enabled, get_masking_mode, load_llm_config
from copilot_llm import LLMError
from copilot_masking import begin_vault, end_vault, resolve_mode, unresolved_mark
from copilot_prompts import resolve_language, with_language
from detection_core import DETECTION_SYSTEM_PROMPT, build_detection_prompt
from copilot_schema import build_schema_context
from copilot_toolguard import SPL_TIME_NOTE

logger = logging.getLogger(__name__)

# Enabled only on the agentic engine: probe real fields + verify the rule SPL.
TOOL_ADDENDUM = """

你有以下只读工具可用（按需调用,数据已自动脱敏）：
- list_indexes() / list_sourcetypes(index) / get_fields(index, sourcetype) — 确认规则要引用的 index/sourcetype/字段真实存在、字段名准确
- run_spl(spl) — 跑一遍你写的检测 search,确认它语法正确且能返回数据（不要带 earliest/latest,加上做验证即可）

工作方式：写规则前用 get_fields 核对字段名;写完后用 run_spl 验证检测逻辑能跑通,报错就修正。验证完最终只输出系统提示要求的 JSON 对象。"""

MAX_QUESTION_LEN = 2000


class CopilotDetectionHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for arg in ("natural_language", "index_hint", "sourcetype_hint", "rule_type_hint", "masking_mode", "lang"):
            self.supportedArgs.addOptArg(arg)

    def handleList(self, confInfo):
        confInfo["result"].append("status", "ready")
        confInfo["result"].append("endpoint", "POST natural_language=<detection intent>")

    def handleCreate(self, confInfo):
        try:
            self._require_capability(copilot_base.CAP_WRITE)
            self._enforce_rate_limit()
            question = (self.callerArgs.data.get("natural_language", [None]) or [None])[0]
            if not question or not question.strip():
                raise admin.ArgValidationException("natural_language is required")
            if len(question) > MAX_QUESTION_LEN:
                raise admin.ArgValidationException(f"natural_language exceeds {MAX_QUESTION_LEN} chars")

            index_hint = (self.callerArgs.data.get("index_hint", [None]) or [None])[0]
            sourcetype_hint = (self.callerArgs.data.get("sourcetype_hint", [None]) or [None])[0]
            rule_type_hint = (self.callerArgs.data.get("rule_type_hint", [None]) or [None])[0]

            sk = self.getSessionKey()
            req_mode = (self.callerArgs.data.get("masking_mode", [None]) or [None])[0]
            mask_mode = resolve_mode(get_masking_mode(sk), request_mode=req_mode)
            # cloud/private: numbered placeholders the tools can restore (copilot_masking.Vault)
            vault = begin_vault(mask_mode)
            try:
                schema = build_schema_context(
                    sk, index=index_hint, sourcetype=sourcetype_hint,
                    mask_mode=mask_mode, user=getattr(self, "userName", None) or "",
                )
            except Exception as e:
                logger.warning("copilot_detection schema fetch failed (non-fatal): %s", e)
                schema = ""

            cfg = load_llm_config(sk)

            user_prompt = build_detection_prompt(question.strip(), schema or None, rule_type_hint or None)
            tools_on = copilot_bootstrap.agentic_available() and agentic_tools_enabled("detection")
            system_prompt = DETECTION_SYSTEM_PROMPT + TOOL_ADDENDUM if tools_on else DETECTION_SYSTEM_PROMPT
            lang = resolve_language(cfg.get("response_language"), (self.callerArgs.data.get("lang", [None]) or [None])[0])
            system_prompt = with_language(system_prompt + SPL_TIME_NOTE, lang)
            t0 = time.time()
            try:
                result, engine, usage = copilot_router.chat_json(sk, system_prompt, user_prompt, cfg,
                                                          max_tokens=4096, tools=tools_on, mask_mode=mask_mode,
                                                          user_name=getattr(self, "userName", None))
            except LLMError as e:
                logger.error("copilot_detection LLM error: %s", e)
                audit_record("detection", getattr(self, "userName", None), model=cfg.get("model"),
                             masking_mode=mask_mode, input_chars=len(question),
                             latency_ms=int((time.time() - t0) * 1000), refused=True, error=str(e)[:200])
                raise admin.AdminManagerException(f"llm_error: {e}")

            if vault:  # placeholders -> real values: the rule's SPL is deployed as-is
                result = vault.unmask_obj(result, unresolved_mark(lang))
            rule = result.get("rule")
            confInfo["result"].append("rule", json.dumps(rule, ensure_ascii=False) if rule is not None else "")
            confInfo["result"].append("explanation", result.get("explanation") or "")
            confInfo["result"].append("confidence", result.get("confidence") or "")
            confInfo["result"].append("confidence_reason", result.get("confidence_reason") or "")
            confInfo["result"].append("rule_type", result.get("rule_type") or "")
            confInfo["result"].append("refused", "true" if rule is None else "false")
            audit_record("detection", getattr(self, "userName", None), engine=engine, usage=usage, model=cfg.get("model"),
                         masking_mode=mask_mode, input_chars=len(question),
                         latency_ms=int((time.time() - t0) * 1000), refused=(rule is None),
                         rule_type=result.get("rule_type"), confidence=result.get("confidence"),
                         tools=(engine == "agentic" and tools_on))

        except admin.ArgValidationException:
            raise
        except admin.AdminManagerException:
            raise
        except Exception:
            logger.exception("copilot_detection unexpected error")
            raise ApiError("internal_error_logged")
        finally:
            end_vault()  # pooled handler processes are reused across requests


if __name__ == "__main__":
    admin.init(CopilotDetectionHandler, admin.CONTEXT_NONE)
