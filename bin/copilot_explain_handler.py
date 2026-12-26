# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Log Explain REST handler. Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_explain"""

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
import copilot_analysis
import copilot_psdecode
import copilot_splcheck
import copilot_time_anchor
from copilot_kvstore import KVStore
from copilot_audit import record as audit_record
from copilot_config import agentic_tools_enabled, get_masking_mode, load_llm_config
from copilot_llm import LLMError
from copilot_masking import (begin_vault, end_vault, mask_result_text, mask_spl, mask_spl_rows, mask_text,
                              resolve_mode, unresolved_mark)
from copilot_prompts import (EXPLAIN_RESULT_SYSTEM_PROMPT, EXPLAIN_SYSTEM_PROMPT,
                             build_explain_prompt, build_explain_result_prompt,
                             resolve_language, with_language)
from copilot_toolguard import ANALYST_SPL_NOTE

logger = logging.getLogger(__name__)

# Enabled only on the agentic engine: let the Agent check this log against the
# sourcetype's real fields / baseline.
TOOL_ADDENDUM = """

你有以下只读工具可用（按需,数据已自动脱敏）：
- get_fields(index, sourcetype) — 看该数据源的真实字段名与采样,帮你准确理解字段含义
- list_indexes() / list_sourcetypes(index) — 摸清数据源
- run_spl(spl) — 跑只读 SPL 对照基线（如该 sourcetype 近期同类事件是否常见,判断这条是否异常）

若这条日志能看出 index/sourcetype,可用 get_fields 核对字段语义,或 run_spl 看这类事件平时多不多来佐证 severity。不必每次都调。分析完只输出系统提示要求的 JSON 对象。"""

MAX_EVENT_LEN = 20000


class CopilotExplainHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for arg in ("event", "sourcetype", "masking_mode", "lang",
                    "op", "question", "spl", "sample_rows", "total", "index", "from_result", "result_spl"):
            self.supportedArgs.addOptArg(arg)

    def handleList(self, confInfo):
        confInfo["result"].append("status", "ready")
        confInfo["result"].append("endpoint", "POST event=<raw event>")

    def handleCreate(self, confInfo):
        try:
            self._enforce_rate_limit()
            data = self.callerArgs.data
            op = (data.get("op", [None]) or [None])[0] or "explain"
            # op=explain_spl：解释一段 SPL + 给等价更快的改写（首页「解释这条
            # SPL」按钮）。与 `| splexplain` 同一核心（copilot_splexplain）。
            if op == "explain_spl":
                spl = (data.get("spl", [None]) or [None])[0] or ""
                if not spl.strip():
                    raise admin.ArgValidationException("spl is required")
                from copilot_splexplain import explain_spl
                sk = self.getSessionKey()
                user = getattr(self, "userName", None)
                lang = (data.get("lang", [None]) or [None])[0]
                t0 = time.time()
                try:
                    result, engine, usage = explain_spl(sk, spl, user or "unknown", lang)
                except LLMError as e:
                    audit_record("explain_spl", user, input_chars=len(spl), refused=True,
                                 latency_ms=int((time.time() - t0) * 1000), error=str(e)[:200])
                    raise admin.AdminManagerException(f"llm_error: {e}")
                confInfo["result"].append("analysis", json.dumps(result, ensure_ascii=False))
                audit_record("explain_spl", user, engine=engine, usage=usage, input_chars=len(spl),
                             latency_ms=int((time.time() - t0) * 1000),
                             estimated_gain=result.get("estimated_gain"))
                return
            # op=explain_result：解读整份结果（对话面「解读结果」按钮）。输入是
            # 问题 + SPL + 样本行，输出形状与单条解读相同，前端同一个对话框。
            explain_result = op == "explain_result"
            sourcetype = (data.get("sourcetype", [None]) or [None])[0]
            if explain_result:
                spl = (data.get("spl", [None]) or [None])[0] or ""
                if not spl.strip():
                    raise admin.ArgValidationException("spl is required")
                try:
                    sample_rows = json.loads((data.get("sample_rows", ["[]"]) or ["[]"])[0] or "[]")
                except ValueError:
                    raise admin.ArgValidationException("sample_rows must be JSON")
                if not isinstance(sample_rows, list):
                    sample_rows = []
                event = json.dumps(sample_rows[:5], ensure_ascii=False)
            else:
                event = (data.get("event", [None]) or [None])[0]
            if not event or not event.strip():
                raise admin.ArgValidationException("event is required")
            if len(event) > MAX_EVENT_LEN:
                raise admin.ArgValidationException(
                    f"event exceeds {MAX_EVENT_LEN} chars"
                )

            # Explain output is a verbose structured JSON (summary + key_fields
            # + indicators + investigation). Needs both headroom (so it isn't
            # truncated into invalid JSON) and a longer read timeout (the long
            # generation regularly exceeds the 60s default).
            sk = self.getSessionKey()
            req_mode = (self.callerArgs.data.get("masking_mode", [None]) or [None])[0]
            mode = resolve_mode(get_masking_mode(sk), request_mode=req_mode)
            # cloud/private: numbered placeholders the tools can restore (copilot_masking.Vault)
            vault = begin_vault(mode)
            # Result rows reach here in clear (the chat preview isn't masked):
            # mask each column by the field it came from in the turn's SPL
            # (`rename user AS who`, `eval who=user`, lookup outputs). A per-row
            # explain from the chat says so with from_result; no SPL = fail closed.
            if explain_result:
                event = json.dumps(mask_spl_rows(spl, sample_rows[:5], mode), ensure_ascii=False)
            elif (data.get("from_result", [None]) or [None])[0]:
                event = mask_result_text(event, (data.get("result_spl", [None]) or [None])[0] or None, mode)
            # -enc payloads: decoded beside, base64 hidden from the model outside airgapped.
            safe_event = mask_text(copilot_psdecode.enrich_text(event, mode != "airgapped").strip(), mode)

            cfg = load_llm_config(sk)
            if explain_result:
                total_raw = (data.get("total", [None]) or [None])[0]
                try:
                    total = int(float(total_raw)) if total_raw not in (None, "") else None
                except ValueError:
                    total = None
                user_prompt = build_explain_result_prompt(
                    # The chat turn's SPL holds real values restored from cloud
                    # placeholders; mask its literals like the sample rows.
                    (data.get("question", [""]) or [""])[0] or "", mask_spl(spl, mode),
                    json.loads(safe_event), total, (data.get("index", [None]) or [None])[0])
                tools_on = False
                anchor = None
                system_prompt = EXPLAIN_RESULT_SYSTEM_PROMPT
            else:
                user_prompt = build_explain_prompt(safe_event, sourcetype or None)
                tools_on = copilot_bootstrap.agentic_available() and agentic_tools_enabled("explain")
                system_prompt = EXPLAIN_SYSTEM_PROMPT + TOOL_ADDENDUM if tools_on else EXPLAIN_SYSTEM_PROMPT
                # One event with its own time: the agent's follow-up searches sit
                # around it, as an investigation's do (copilot_time_anchor).
                anchor = copilot_time_anchor.find_anchor(event) if tools_on else None
                if anchor:
                    system_prompt += copilot_time_anchor.prompt_note(anchor)
            system_prompt += copilot_psdecode.PROMPT_NOTE + ANALYST_SPL_NOTE
            lang = resolve_language(cfg.get("response_language"),
                                    (self.callerArgs.data.get("lang", [None]) or [None])[0])
            system_prompt = with_language(system_prompt, lang)
            t0 = time.time()
            try:
                result, engine, usage = copilot_router.chat_json(sk, system_prompt, user_prompt, cfg,
                                                          max_tokens=4096, timeout_seconds=150,
                                                          tools=tools_on, mask_mode=mode,
                                                          user_name=getattr(self, "userName", None),
                                                          anchor=copilot_time_anchor.iso(anchor) if anchor else None)
            except LLMError as e:
                logger.error("copilot_explain LLM error: %s", e)
                audit_record("explain", getattr(self, "userName", None), model=cfg.get("model"),
                             masking_mode=mode, input_chars=len(event),
                             latency_ms=int((time.time() - t0) * 1000), refused=True, error=str(e)[:200])
                raise admin.AdminManagerException(f"llm_error: {e}")

            if vault:  # the analyst's own UI/archive shows real values, never the LLM
                result = vault.unmask_obj(result, unresolved_mark(lang))
            # advice SPL splunkd won't parse / unknown or empty indexes, as investigation's
            copilot_splcheck.mark_actions(result, sk, getattr(self, "userName", None), field="investigation")
            confInfo["result"].append("analysis", json.dumps(result, ensure_ascii=False))
            try:  # best-effort archive — never break the analysis response
                copilot_analysis.record(KVStore(sk), "explain", result,
                                        owner=getattr(self, "userName", None), masking_mode=mode)
            except Exception:
                pass
            audit_record("explain", getattr(self, "userName", None), engine=engine, usage=usage, model=cfg.get("model"),
                         masking_mode=mode, input_chars=len(event),
                         latency_ms=int((time.time() - t0) * 1000),
                         severity=result.get("severity"), confidence=result.get("confidence"),
                         tools=(engine == "agentic" and tools_on))

        except admin.ArgValidationException:
            raise
        except admin.AdminManagerException:
            raise
        except Exception:
            logger.exception("copilot_explain unexpected error")
            raise ApiError("internal_error_logged")
        finally:
            end_vault()  # pooled handler processes are reused across requests


if __name__ == "__main__":
    admin.init(CopilotExplainHandler, admin.CONTEXT_NONE)
