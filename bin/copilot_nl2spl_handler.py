# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""NL→SPL REST handler. Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_nl2spl"""

import json as _json
import logging
import os
import sys
import time
import uuid

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_bootstrap
import copilot_cache
import copilot_conversations
import copilot_corrections
import copilot_kb
import copilot_base
from copilot_api_errors import ApiError
import copilot_progress
import copilot_router
import copilot_solutions
import copilot_troubleshoot
from copilot_audit import record as audit_record
from copilot_config import agentic_tools_enabled, get_masking_mode, load_llm_config
from copilot_llm import LLMError

# Appended to the system prompt only when the agentic engine + local tools are
# available, turning NL→SPL from "we pre-feed context" into autonomous probing.
TOOL_ADDENDUM = """

你还可以调用以下只读工具（按需,不是每次都要全调）：
- list_indexes() — 列出实例里真实存在的 index 及事件数
- list_sourcetypes(index) — 某 index 下的 sourcetype
- get_fields(index, sourcetype) — 该数据源近24h的真实字段名 + 采样值
- run_spl(spl) — 跑一段只读 SPL 验证它能否正常返回（报错会回传错误信息）
- search_kb(query) — 检索客户知识库;其中来自「Splunk 对象」的条目是本实例真实存在的 lookup / 宏 / 数据模型 / 保存搜索

工作方式：拿不准用哪个 index / 字段时,先用 list_indexes / get_fields 探查真实 schema 再写;
问题涉及主机负责人、资产、部门、黑白名单这类**数据里没有、要靠 lookup 补的信息**时,先 search_kb 找现成的 lookup / 宏,有就直接 `| lookup` / 调宏,不要猜字段;
写完 SPL 后**强烈建议**用 run_spl 验证它语法正确且能返回数据,若报错则据错误信息修正后再定稿。
工具调用结束后,最终只输出系统提示要求的那个 JSON 对象,不要把工具中间结果混进去。"""
from copilot_masking import begin_vault, end_vault, mask_spl, resolve_mode, unresolved_mark
from copilot_prompts import SYSTEM_PROMPT, TROUBLESHOOT_NOTE, build_user_prompt, resolve_language, with_language
from copilot_schema import build_schema_context
from copilot_toolguard import ANALYST_SPL_NOTE

logger = logging.getLogger(__name__)

MAX_QUESTION_LEN = 2000


class CopilotNL2SPLHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for arg in ("natural_language", "index_hint", "sourcetype_hint", "earliest_hint",
                    "thread_id", "use_kb", "masking_mode", "lang", "request_id",
                    # solutions / corrections ops (see _handle_op)
                    "op", "question", "index", "sourcetype", "spl", "hits", "confidence",
                    "key", "enabled", "title", "content", "reason"):
            self.supportedArgs.addOptArg(arg)

    def _arg(self, key, default=None):
        vals = self.callerArgs.data.get(key) if self.callerArgs and self.callerArgs.data else None
        return (vals[0] if vals else default) if vals else default

    def handleList(self, confInfo):
        # op=solutions：解法库全表（知识库页「解法库」页签）。只读；社区版可用。
        if self._arg("op") == "solutions":
            rows = copilot_solutions.list_all(self.getSessionKey())
            confInfo["result"].append("solutions", _json.dumps(rows, ensure_ascii=False))
            confInfo["result"].append("total", str(len(rows)))
            return
        confInfo["result"].append("status", "ready")
        confInfo["result"].append("endpoint", "POST natural_language=<question> | op=solution_record|solution_demote|solution_toggle|solution_delete|correction_confirm")

    # ------------------------------------------------------------------
    # Solutions library + corrections — small POST ops beside generation.
    # Not license-gated (no LLM except correction_confirm's none) but write-gated:
    # a proven example feeds everyone's prompt, so viewers can't record one.
    # ------------------------------------------------------------------
    def _handle_op(self, op, confInfo):
        self._gate_op(op, admin=("solution_delete",),
                      write=("solution_record", "solution_demote", "solution_toggle", "correction_confirm"))
        sk = self.getSessionKey()
        user = getattr(self, "userName", None) or "unknown"
        if op == "solution_record":
            key = copilot_solutions.record(
                sk, self._arg("question", ""), self._arg("index", ""), self._arg("spl", ""),
                int(self._arg("hits", 0) or 0), user,
                sourcetype=self._arg("sourcetype", ""), confidence=self._arg("confidence", ""))
            confInfo["result"].append("recorded", "true" if key else "false")
            confInfo["result"].append("key", key or "")
        elif op == "solution_demote":
            n = copilot_solutions.demote(sk, self._arg("question", ""), self._arg("index", ""), user,
                                         self._arg("reason", "thumbs_down"))
            confInfo["result"].append("updated", str(n))
        elif op == "solution_toggle":
            enabled = str(self._arg("enabled", "1")).lower() in ("1", "true", "yes", "on")
            ok = copilot_solutions.set_enabled(sk, self._arg("key", ""), enabled)
            confInfo["result"].append("ok", "true" if ok else "false")
        elif op == "solution_delete":
            ok = copilot_solutions.delete(sk, self._arg("key", ""))
            confInfo["result"].append("ok", "true" if ok else "false")
        elif op == "correction_confirm":
            doc_id = copilot_corrections.capture(
                sk, self._arg("title", ""), self._arg("content", ""), user,
                question=self._arg("question", ""), index=self._arg("index", ""),
                sourcetype=self._arg("sourcetype", ""))
            confInfo["result"].append("doc_id", doc_id or "")
            confInfo["result"].append("captured", "true" if doc_id else "false")
            audit_record("correction_confirm", user, captured=bool(doc_id), index=self._arg("index", ""))
        else:
            raise admin.ArgValidationException(f"unknown op: {op}")

    def _troubleshoot(self, sk, target, index_hint):
        """(report, error) of the guided check the model asked for. Rules only: the
        report goes to the user, never back to the model."""
        if not isinstance(target, dict) or not target.get("flow"):
            return None, ""
        lang = resolve_language("", self._arg("lang"))
        args = {k: target.get(k) for k in ("index", "sourcetype", "host", "savedsearch", "spl")}
        if target["flow"] == "data" and not args["index"] and index_hint and "*" not in index_hint:
            args["index"] = index_hint
        try:
            report = copilot_troubleshoot.run_live(sk, str(target["flow"]), args, self._conf_stanza(sk, "platform"),
                                                   lang)
            return report, ""
        except copilot_troubleshoot.BadInput:
            return None, ("Name the exact index, alert or search to troubleshoot, without wildcards, and ask again."
                          if lang == "en" else "请写明要排查的索引、告警或搜索的完整名字（不要用通配符），再问一次。")
        except Exception as e:
            logger.warning("copilot_nl2spl troubleshooting failed: %s", e)
            return None, ("Troubleshooting could not finish. Try again, or use Platform health > Troubleshoot."
                          if lang == "en" else "排查没能完成，请重试，或到「平台健康 → 排错」里查。")

    def handleCreate(self, confInfo):
        op = self._arg("op")
        if op:
            try:
                self._handle_op(op, confInfo)
            except (admin.ArgValidationException, admin.AdminManagerException):
                raise
            except Exception:
                logger.exception("copilot_nl2spl op=%s unexpected error", op)
                raise ApiError("internal_error_logged")
            return
        # Live-progress channel: the browser polls copilot_progress?id=<request_id>
        # while this (buffered) request runs. The path is env-passed so the
        # agentic tools.py subprocess appends real phase events; popped in finally.
        progress_path = copilot_progress.path_for(
            (self.callerArgs.data.get("request_id", [None]) or [None])[0])
        if progress_path:
            os.environ["RST_COPILOT_PROGRESS_FILE"] = progress_path
            copilot_progress.emit(path=progress_path, phase="理解意图")
        try:
            self._enforce_rate_limit()
            question = (self.callerArgs.data.get("natural_language", [None]) or [None])[0]
            if not question or not question.strip():
                raise admin.ArgValidationException("natural_language is required")
            if len(question) > MAX_QUESTION_LEN:
                raise admin.ArgValidationException(
                    f"natural_language exceeds {MAX_QUESTION_LEN} chars"
                )

            hints = {
                "index": (self.callerArgs.data.get("index_hint", [None]) or [None])[0],
                "sourcetype": (self.callerArgs.data.get("sourcetype_hint", [None]) or [None])[0],
                "earliest": (self.callerArgs.data.get("earliest_hint", [None]) or [None])[0],
            }
            hints = {k: v for k, v in hints.items() if v}
            thread_id = (self.callerArgs.data.get("thread_id", [None]) or [None])[0] or None
            user = getattr(self, "userName", None) or "unknown"

            # Pull live schema (index/sourcetype/field names + samples) so the
            # model uses real fields instead of guessing. Best-effort: a schema
            # fetch failure must never block SPL generation.
            sk = self.getSessionKey()
            req_mode = (self.callerArgs.data.get("masking_mode", [None]) or [None])[0]
            mask_mode = resolve_mode(get_masking_mode(sk), request_mode=req_mode)
            # cloud/private: numbered placeholders (copilot_masking.Vault). Schema samples
            # and tool rows the model copies into its SPL are restored below, so
            # the returned query runs against the real values.
            vault = begin_vault(mode=mask_mode)
            try:
                schema = build_schema_context(
                    sk,
                    index=hints.get("index"),
                    sourcetype=hints.get("sourcetype"),
                    mask_mode=mask_mode,
                    user=user,
                )
            except Exception as e:
                logger.warning("copilot_nl2spl schema fetch failed (non-fatal): %s", e)
                schema = ""

            if thread_id:
                prior, history_meta = copilot_conversations.prior_turns_with_meta(sk, thread_id, user=user)
            else:
                prior, history_meta = [], {"available": 0, "used": 0, "dropped": 0, "truncated": False}

            use_kb = str((self.callerArgs.data.get("use_kb", [""]) or [""])[0]).lower() in ("1", "true", "yes", "on")
            reference = ""
            kb_hits = 0
            kb_refs = []
            # Synced Splunk objects (lookups / macros / data models) are facts
            # about THIS instance, so they are injected on every request; manual
            # runbooks stay opt-in via use_kb. One retrieve serves both.
            try:
                hits = copilot_kb.retrieve(sk, question.strip(), k=5, user=user)
                if not use_kb:
                    # Synced objects AND confirmed chat corrections are facts about
                    # THIS instance — always on. Manual runbooks stay opt-in.
                    hits = [h for h in hits if (h.get("meta") or {}).get("source")
                            in (copilot_kb.OBJECT_SOURCE, copilot_corrections.SOURCE)]
                kb_hits = len(hits)
                reference = copilot_kb.reference_block(hits, mask_mode)
                kb_refs = [{"title": h.get("title", ""), "score": h.get("score", 0),
                            "source": (h.get("meta") or {}).get("source") or "manual"} for h in hits]
            except Exception as e:
                logger.warning("copilot_nl2spl kb retrieve failed (non-fatal): %s", e)

            cfg = load_llm_config(sk)

            # Solutions library: questions this instance already answered with an
            # SPL that returned rows, same index → worked examples in the prompt.
            # A lookup fault leaves no worked examples; NL→SPL still answers.
            examples = []
            try:
                examples = copilot_solutions.similar(sk, question.strip(), hints.get("index", "") or "", user,
                                                     self._conf_stanza(sk, "solutions"))
            except Exception as e:
                logger.warning("copilot_nl2spl solutions lookup failed (non-fatal): %s", e)

            # Correction capture: an offhand "不对，要看 X" in a follow-up turn is
            # distilled into a durable fact and PROPOSED — the frontend shows a
            # confirm bar; nothing lands in the KB until op=correction_confirm.
            correction = None
            if prior and prior[-1].get("spl") and copilot_corrections.looks_like_correction(question):
                last = prior[-1] if isinstance(prior[-1], dict) else {}
                last_spl = last.get("spl", "")
                correction = copilot_corrections.distill(
                    sk, cfg, question.strip(), question=last.get("question", ""),
                    index=hints.get("index", "") or "",
                    spl=mask_spl(last_spl, mask_mode), user=user)
                if vault and correction:
                    # Once confirmed this fact lands in the KB and is injected
                    # into every later prompt — keep it masked, minus the
                    # run-scoped numbers.
                    correction = vault.relock(correction)

            # Saved SPL can hold real values restored from placeholders in an
            # earlier (cloud) turn; those must not flow back to the LLM in any
            # masked mode. (The typed question itself is sent as typed — see
            # docs/COMPLIANCE.md §4.) mask_spl is a no-op for airgapped.
            llm_prior = [dict(t, spl=mask_spl(t.get("spl") or "", mask_mode)) for t in prior]
            llm_examples = [dict(e, spl=mask_spl(e.get("spl") or "", mask_mode)) for e in examples]
            user_prompt = build_user_prompt(question.strip(), hints or None, schema or None,
                                            llm_prior or None, reference or None, llm_examples or None)

            # When the agentic engine + local tools are present, let the model
            # autonomously probe schema + self-verify SPL via bin/tools.py.
            tools_on = copilot_bootstrap.agentic_available() and agentic_tools_enabled("nl2spl")
            system_prompt = SYSTEM_PROMPT + TOOL_ADDENDUM if tools_on else SYSTEM_PROMPT
            lang = resolve_language(cfg.get("response_language"),
                                    (self.callerArgs.data.get("lang", [None]) or [None])[0])
            system_prompt = with_language(system_prompt + TROUBLESHOOT_NOTE + ANALYST_SPL_NOTE, lang)

            # Response cache: two analysts asking the same thing (same scope +
            # masking + engine) within the TTL share one LLM call. Skip for
            # multi-turn (thread) and KB requests, whose context varies.
            # Object hits change only on re-sync (rare, admin action); a cached
            # answer built with them is still valid within the TTL.
            cacheable = not thread_id and not use_kb
            # MUST include user: the cached SPL is generated from build_schema_context,
            # which is RBAC-filtered per user (schema caches are user-keyed for exactly
            # this reason). Omitting user lets user B receive an answer built against
            # user A's index/field set — a wrong answer + schema-detail leak.
            cache_parts = (user, question.strip(), hints.get("index", ""), hints.get("sourcetype", ""),
                           mask_mode, "tools" if tools_on else "notools", lang,
                           ",".join(sorted(str(e.get("key")) for e in examples)),
                           # A new correction / synced object must not serve a stale cached answer.
                           ",".join(sorted(f"{r.get('title')}" for r in kb_refs)))
            from_cache = False

            t0 = time.time()
            cached = copilot_cache.get(cache_parts) if cacheable else None
            if cached is not None:
                result, engine, usage, from_cache = cached["result"], cached["engine"], None, True
            else:
                if progress_path:
                    copilot_progress.emit(path=progress_path, phase="生成查询")
                try:
                    result, engine, usage = copilot_router.chat_json(sk, system_prompt, user_prompt, cfg, tools=tools_on,
                                                              mask_mode=mask_mode, user_name=user)
                except LLMError as e:
                    logger.error("copilot_nl2spl LLM error: %s", e)
                    audit_record("nl2spl", getattr(self, "userName", None), model=cfg.get("model"),
                                 masking_mode=mask_mode,
                                 input_chars=len(question), latency_ms=int((time.time() - t0) * 1000),
                                 refused=True, error=str(e)[:200])
                    raise admin.AdminManagerException(f"llm_error: {e}")
                if vault:  # placeholders -> real values: this SPL is shown and run by the analyst
                    result = vault.unmask_obj(result, unresolved_mark(lang))
                if cacheable and result.get("spl"):
                    copilot_cache.put(cache_parts, {"result": result, "engine": engine})

            report, failed = self._troubleshoot(sk, result.get("troubleshoot"), hints.get("index"))
            spl = None if report else result.get("spl")
            if failed and not spl:  # "Checking why …" would read as the answer
                result["explanation"] = failed
            if report:
                confInfo["result"].append("troubleshoot", _json.dumps(report, ensure_ascii=False))
            confInfo["result"].append("spl", spl if spl is not None else "")
            confInfo["result"].append("explanation", result.get("explanation") or "")
            confInfo["result"].append("confidence", result.get("confidence") or "")
            confInfo["result"].append(
                "confidence_reason", result.get("confidence_reason") or ""
            )
            confInfo["result"].append("refused", "true" if spl is None and not report else "false")

            # Persist the turn so the conversation can continue + replay later.
            if not thread_id:
                thread_id = uuid.uuid4().hex
            if spl or report:
                copilot_conversations.save_turn(sk, thread_id, user, question.strip(), spl or "",
                                                result.get("confidence") or "")
            confInfo["result"].append("thread_id", thread_id)
            confInfo["result"].append("history_used", str(history_meta.get("used", 0)))
            confInfo["result"].append("history_dropped", str(history_meta.get("dropped", 0)))
            confInfo["result"].append("cached", "true" if from_cache else "false")
            if kb_refs:
                confInfo["result"].append("kb_references", _json.dumps(kb_refs, ensure_ascii=False))
            if examples:
                confInfo["result"].append("solutions_used", _json.dumps(
                    [{"question": e.get("question"), "score": e.get("score")} for e in examples],
                    ensure_ascii=False))
            if correction:
                confInfo["result"].append("correction_proposal", _json.dumps(correction, ensure_ascii=False))
                # The SPL produced in a correction turn answers the PREVIOUS question;
                # the frontend records it under that question (overwriting the wrong one).
                confInfo["result"].append("correction_of", (prior[-1].get("question") if prior else "") or "")

            audit_record("nl2spl", user, engine=engine, usage=usage, model=cfg.get("model"),
                         masking_mode=mask_mode,
                         input_chars=len(question), latency_ms=int((time.time() - t0) * 1000),
                         refused=(spl is None and not report), troubleshoot=report["flow"] if report else None,
                         confidence=result.get("confidence"),
                         scoped=bool(hints.get("index")), thread_id=thread_id,
                         kb_hits=kb_hits if use_kb else None, cached=from_cache or None,
                         tools=(engine == "agentic" and tools_on),
                         solutions_used=len(examples) or None,
                         correction_proposed=bool(correction) or None)

        except admin.ArgValidationException:
            raise
        except admin.AdminManagerException:
            raise
        except Exception:
            logger.exception("copilot_nl2spl unexpected error")
            raise ApiError("internal_error_logged")
        finally:
            # Mark done (frontend stops polling + file self-cleans) and pop the
            # env. The pop is load-bearing: splunkd reuses pooled handler
            # processes across requests (measured — see copilot_ratelimit.py),
            # so a leftover path would make the NEXT request append its phases
            # to this request's progress file.
            if progress_path:
                copilot_progress.emit(path=progress_path, phase="完成", done=True)
                os.environ.pop("RST_COPILOT_PROGRESS_FILE", None)
            end_vault()


    def _conf_stanza(self, sk, stanza) -> dict:
        import splunk.entity as entity
        try:
            ent = entity.getEntity("configs/conf-copilot", stanza, namespace="rst_splunk_ai_copilot",
                                   owner="nobody", sessionKey=sk)
            return {k: v for k, v in dict(ent).items() if not k.startswith("eai:")}
        except Exception:
            return {}


if __name__ == "__main__":
    admin.init(CopilotNL2SPLHandler, admin.CONTEXT_NONE)
