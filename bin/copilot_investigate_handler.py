# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Alert Investigation handler. Accepts a single alert event + optional context
events, returns a structured investigation conclusion (timeline / attack_chain /
MITRE / assets / recommended actions).
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_investigate."""

import json
import logging
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_bootstrap
import copilot_base
import copilot_analysis
import copilot_case_context
import copilot_enrich
import copilot_psdecode
import copilot_router
import copilot_splcheck
import copilot_time_anchor
from copilot_audit import record as audit_record
from copilot_config import agentic_tools_enabled, get_masking_mode, load_llm_config
from ee_loader import try_ee
from copilot_kvstore import KVStore
from copilot_llm import LLMError
from copilot_masking import (MODE_AIRGAPPED, begin_vault, end_vault, mask_doc, mask_result_text, mask_text,
                              resolve_mode, unresolved_mark)
from copilot_api_errors import ApiError
from copilot_prompts import resolve_language, with_language
from alert_investigation_core import (
    FOLLOWUP_NO_TOOLS_NOTE, FOLLOWUP_SYSTEM_NOTE, FOLLOWUP_TOOLS_NOTE, HISTORY_NOTE, INVESTIGATE_SYSTEM_PROMPT,
    NEARBY_EMPTY_NOTE, NEARBY_NOTE, NEARBY_PARTIAL_NOTE, NEARBY_ZONE_NOTE, NOT_A_CONCLUSION_NOTE,
    build_followup_prompt, build_history_block, build_investigate_prompt,
)
from copilot_toolguard import ANALYST_SPL_NOTE

logger = logging.getLogger(__name__)

MAX_ALERT_LEN = 20000
MAX_CONTEXT_LEN = 40000
MAX_QUESTION_LEN = 2000
MAX_PRIOR_LEN = 40000

# Bookkeeping on a returned conclusion that is not part of the finding itself:
# left out when the conclusion goes back to the LLM as a follow-up's background.
_PRIOR_DROP = ("tool_trace", "evidence_check", "mask_hints", "spl_check", "context_count", "agentic",
               "agentic_steps", "degraded", "fallback_searches", "rag_chunks_used", "past_cases_used", "parent_id", "analysis_id")


def evidence_context(calls, mode, limit=None):
    """What the failed agentic turn already pulled with run_spl, as context for
    the requests fallback: [{query, rows}] (rows = the masked rows the model
    saw). Same read-only guard, same masking, zero extra searches or time.
    Earliest queries win when it would exceed ``limit`` (what's left of
    MAX_CONTEXT_LEN after the caller's own context). Re-masked as a
    whole like caller-supplied context (the rows already were, in the tool).
    Returns (text, n_queries, n_rows) or (None, 0, 0)."""
    items = _evidence_items(calls)
    limit = MAX_CONTEXT_LEN if limit is None else limit
    while items and len(json.dumps(items, ensure_ascii=False)) > limit:
        items.pop()
    if not items:
        return None, 0, 0
    return (mask_text(json.dumps(items, ensure_ascii=False), mode), len(items),
            sum(len(i["rows"]) for i in items))


def _evidence_items(calls):
    return [{"query": c.get("spl") or "", "rows": c["evidence"]}
            for c in calls or []
            if isinstance(c, dict) and c.get("tool") == "run_spl" and c.get("ok") and c.get("evidence")]


def count_context(context, engine, calls, fallback_rows):
    """The dialog's 「上下文 N 条」: entries the conclusion was actually built
    from — caller-supplied context events, plus the run_spl rows the model saw
    (agentic) or was handed in the requests fallback prompt. Nothing set it
    before, so the header always read 0."""
    n = 0
    if context:
        try:
            doc = json.loads(context)
            n += len(doc) if isinstance(doc, list) else 1
        except (TypeError, ValueError):
            n += 1  # plaintext context = one blob
    if engine == "agentic":
        n += sum(len(i["rows"]) for i in _evidence_items(calls))
    elif engine == "requests":
        n += fallback_rows
    return n


def answered_from(engine, calls, used_q):
    """The tool calls whose output the answering prompt actually carried: all
    of them when the agent answered; after a fallback, only the run_spl
    results evidence_context fitted in (its first ``used_q``, earliest first)."""
    if engine == "agentic":
        return calls
    return [c for c in calls or [] if isinstance(c, dict) and c.get("tool") == "run_spl"
            and c.get("ok") and c.get("evidence")][:used_q]


def attach_evidence_check(result, vault, alert, context, asset_block, calls, extra=()):
    """Mark the conclusion's claims that the evidence doesn't back
    (copilot_evidence_check). ``result`` is already unmasked, so the evidence
    rows (tokenised in the trace) are unmasked here in memory only to compare
    in the same value space — they are never stored. ``extra``: further
    sources a follow-up's claims may rest on. Best-effort: a checker failure
    leaves the conclusion unannotated."""
    try:
        import copilot_evidence_check
        rows = copilot_evidence_check.evidence_rows(calls)
        searched = copilot_evidence_check.evidence_searches(calls)
        if vault:
            rows = vault.unmask_obj(rows)
            searched = [vault.unmask_text(s) for s in searched]
        result["evidence_check"] = copilot_evidence_check.check(result, [alert, context, asset_block, *extra, rows],
                                                                searched)
    except Exception as e:
        # Type only: the message / traceback could quote a real value, and the
        # splunkd log is outside what masking covers.
        logger.warning("evidence check failed (%s)", type(e).__name__)


def prior_finding(inv):
    """The earlier conclusion a follow-up continues, without its bookkeeping."""
    return {k: v for k, v in inv.items() if k not in _PRIOR_DROP}


def prior_evidence(inv):
    """The earlier conclusion as evidence for the follow-up's evidence check:
    what it found counts as backed, except the values its own check already
    marked unverified — those stay unverified unless new evidence backs them."""
    text = json.dumps(prior_finding(inv), ensure_ascii=False)
    check = inv.get("evidence_check") if isinstance(inv.get("evidence_check"), dict) else {}
    for item in check.get("items") or []:
        for v in (item.get("values") or []) if isinstance(item, dict) else []:
            if isinstance(v, str) and v:
                # Whole values only: 10.0.0.1 must not cut 10.0.0.15 down to "5".
                text = re.sub(rf"(?<![\w.@-]){re.escape(v)}(?![\w.@-])", "", text)
    return text


def register_hints(inv, vault):
    """Register the real values the earlier run restored into its conclusion
    (its mask_hints, copilot_masking.Vault.hints) before anything else is
    masked, so the alert, the conclusion and the question all get the same
    placeholder for them, wherever only free text names them."""
    hints = inv.get("mask_hints")
    if not vault or not isinstance(hints, list):
        return
    for h in hints[:200]:
        if isinstance(h, list) and len(h) == 2 and all(isinstance(x, str) and x for x in h) and h[0] != h[1]:
            vault.token(h[0], h[1])


def mask_prior(inv, mode, vault):
    """The earlier conclusion masked for the LLM. It is the analyst's copy (real
    values restored), so it is masked again the way the incident exec summary
    does it (copilot_incident.exec_summary): its mask_hints are registered
    first (register_hints) and its asset ids next, then every string is masked
    by those known values and by content. Runs after the alert is masked, so a
    value the alert already tokenised keeps its placeholder."""
    doc = prior_finding(inv)
    if mode == MODE_AIRGAPPED:
        return json.dumps(doc, ensure_ascii=False)
    assets = doc.get("affected_assets")
    if isinstance(assets, list):
        masked = []
        for a in assets:
            if isinstance(a, dict) and isinstance(a.get("id"), str):
                t = str(a.get("type") or "")  # user / ip / email mask by their own rule
                a = dict(a, id=mask_doc({t: a["id"]}, mode)[t])
            masked.append(a)
        doc["affected_assets"] = masked
    if vault:
        doc = vault.mask_known_obj(doc)
    return json.dumps(mask_doc(doc, mode), ensure_ascii=False)


# What an earlier conclusion on the same entity contributes to a new prompt.
_CASE_KEEP = ("summary", "alert_type", "severity", "confidence", "is_likely_false_positive",
              "false_positive_reason", "affected_assets", "mask_hints", "evidence_check")


def history_prompt(cases, mode, vault):
    """(masked lines for the prompt, raw text for the evidence check). Outside
    airgapped a conclusion without its masking record is skipped: names in its
    free text could not be found and would reach the LLM in clear."""
    lines, evidence = [], []
    for c in cases:
        doc = {k: c["payload"][k] for k in _CASE_KEEP if k in c["payload"]}
        if isinstance(doc.get("affected_assets"), list):
            doc["affected_assets"] = doc["affected_assets"][:5]
        if mode != MODE_AIRGAPPED:
            if not vault or not isinstance(doc.get("mask_hints"), list):
                continue
            register_hints(doc, vault)
        try:
            day = time.strftime("%Y-%m-%d", time.gmtime(float(c.get("created_at") or 0)))
        except (TypeError, ValueError, OverflowError, OSError):
            day = "?"
        lines.append(f"[{day}] {mask_prior(doc, mode, vault)}")
        evidence.append(prior_evidence(doc))
    return lines, evidence


def nearby_prompt(rows, mode, vault):
    """(masked JSON for the prompt, the same rows raw for the evidence check)."""
    safe = mask_doc(copilot_psdecode.enrich_obj(rows, mode != MODE_AIRGAPPED), mode)
    if vault:
        safe = vault.mask_known_obj(safe)
    safe = copilot_case_context.clip_rows(safe)
    if not safe:
        return None, None
    return (json.dumps(safe, ensure_ascii=False),
            json.dumps(copilot_psdecode.enrich_obj(rows[:len(safe)]), ensure_ascii=False))


def attach_trace(result, engine, tools_on, calls):
    """Put the agentic retrieval trace on the conclusion (the dialog's 「N 轮」
    pill + 检索过程 section read agentic / agentic_steps / tool_trace), so it is
    returned AND archived with the analysis record. Only when the agentic engine
    with tools actually answered: a requests fallback carries no trace (the
    failed agentic attempt's calls didn't produce this conclusion)."""
    if engine != "agentic" or not tools_on:
        return
    import copilot_agent
    result["agentic"] = True
    result["agentic_steps"] = len(calls)
    result["tool_trace"] = copilot_agent.ui_trace(calls)


def mark_fallback(result, engine, fallback_queries):
    """The agentic turn failed and the requests engine answered (the fallback
    hook only runs then): flag the conclusion ``degraded`` — the dialog's
    banner and the archived record's flag — with how many of the agent's
    searches the fallback reused (0 = it analysed the alert alone)."""
    if engine == "requests" and fallback_queries:
        result["degraded"] = True
        result["fallback_searches"] = fallback_queries[-1][0]


class CopilotInvestigateHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for arg in ("alert", "context", "sourcetype", "masking_mode", "lang",
                    "op", "investigation", "markdown", "ref", "links", "from_result", "result_spl",
                    "analysis_id", "question"):
            self.supportedArgs.addOptArg(arg)

    def handleList(self, confInfo):
        confInfo["result"].append("status", "ready")
        confInfo["result"].append("endpoint", "POST alert=<event> [context=<json array>] | "
                                              "op=followup question=<text> analysis_id=<id> | investigation=<json>")

    def handleCreate(self, confInfo):
        try:
            self._require_capability(copilot_base.CAP_WRITE)
            op = (self.callerArgs.data.get("op", [None]) or [None])[0]
            # Sending an existing conclusion out (notify / ticket) must not need
            # the engine — only generating a new one does.
            if op == "notify":
                self._notify(confInfo)
                return
            if op == "create_ticket":
                self._create_ticket(confInfo)
                return
            self._enforce_rate_limit()
            sk = self.getSessionKey()
            # op=followup: an analyst's question on an earlier conclusion — the
            # archived record (analysis_id) or one the caller posts back.
            followup = self._followup_input(sk) if op == "followup" else None
            alert = (self.callerArgs.data.get("alert", [None]) or [None])[0]
            if followup:
                alert = alert or followup["alert"]
            elif not alert or not alert.strip():
                raise admin.ArgValidationException("alert is required")
            if alert and len(alert) > MAX_ALERT_LEN:
                raise admin.ArgValidationException(f"alert exceeds {MAX_ALERT_LEN} chars")

            context = (self.callerArgs.data.get("context", [None]) or [None])[0]
            if context and len(context) > MAX_CONTEXT_LEN:
                raise admin.ArgValidationException(f"context exceeds {MAX_CONTEXT_LEN} chars")
            sourcetype = (self.callerArgs.data.get("sourcetype", [None]) or [None])[0]

            req_mode = (self.callerArgs.data.get("masking_mode", [None]) or [None])[0]
            mode = resolve_mode(get_masking_mode(sk), request_mode=req_mode)
            # cloud/private: numbered placeholders the tools can restore (copilot_masking.Vault)
            vault = begin_vault(mode)
            if followup and mode != MODE_AIRGAPPED:
                # Its real values are only findable through the hints the
                # earlier masked run recorded: without them (an airgapped run,
                # a posted conclusion stripped of them) names in its free text
                # would reach the LLM in clear. Fail closed.
                if not isinstance(followup["prior"].get("mask_hints"), list):
                    raise admin.ArgValidationException(
                        f"the earlier investigation has no masking record (mask_hints), so a {mode} follow-up "
                        "cannot mask it: run it with masking_mode=airgapped on an on-prem model, or investigate anew")
                register_hints(followup["prior"], vault)
            # Decode PowerShell -enc payloads ourselves BEFORE masking (R4: the
            # model decoded one wrong and invented an IOC); the decoded text is
            # then masked like the rest and counts as evidence.
            # The model's copy swaps the base64 for a placeholder outside
            # airgapped (the payload hides values masking can't see); the
            # evidence/asset copy keeps the original.
            redact = mode != MODE_AIRGAPPED
            model_alert = alert
            from_result = (self.callerArgs.data.get("from_result", [None]) or [None])[0]
            if from_result:
                # A chat result row, in clear: mask by its SPL provenance first
                # (copilot_masking.mask_result_text; no SPL = fail closed).
                model_alert = mask_result_text(
                    alert, (self.callerArgs.data.get("result_spl", [None]) or [None])[0] or None, mode)
            safe_alert = mask_text(copilot_psdecode.enrich_text(model_alert, redact).strip(), mode) if alert else None
            safe_context = mask_text(copilot_psdecode.enrich_text(context, redact).strip(), mode) if context else None
            # Archived as given: a later follow-up runs on it again. Not a chat
            # result row: its masking needs the SPL it came from, which a
            # follow-up does not have (fail closed — the follow-up goes without).
            source_alert = None if from_result else alert
            alert = copilot_psdecode.enrich_text(alert) if alert else alert
            context = copilot_psdecode.enrich_text(context) if context else context

            # Gathered here, not by the model: the alert entity's own logs, earlier
            # conclusions on it and the runbooks (copilot_case_context).
            try:
                doc = json.loads(alert or "null")  # raw values: they go to Splunk, not to the LLM
            except (TypeError, ValueError):
                doc = None
            auto_context = copilot_case_context.enabled()
            nearby = cases = None
            refs, kb_used, kb_evidence = "", 0, []
            if auto_context:
                if not context and isinstance(doc, dict):
                    nearby = copilot_case_context.nearby_events(sk, doc)
                    if nearby:
                        safe_context, context = nearby_prompt(nearby, mode, vault)
                if not followup and isinstance(doc, dict):
                    cases = copilot_case_context.past_cases(KVStore(sk), doc, source_alert)
                hits = copilot_case_context.kb_hits(sk, doc, followup["question"] if followup else "",
                                                    getattr(self, "userName", None))
                if hits:
                    import copilot_kb
                    refs, kb_used = copilot_kb.reference_block(hits, mode), len(hits)
                    if vault:
                        refs = vault.mask_known(refs)
                    kb_evidence = [f"{h.get('title', '')} {h.get('text', '')}" for h in hits]
            case_lines, case_evidence = history_prompt(cases or [], mode, vault)
            history = build_history_block(case_lines) if case_lines else ""

            cfg = load_llm_config(sk)
            if followup:
                # Masked after the alert, in the same vault: a value the alert
                # tokenised keeps its placeholder in the conclusion and the question.
                safe_prior = mask_prior(followup["prior"], mode, vault)
                question = followup["question"]
                safe_question = mask_text(vault.mask_known(question) if vault else question, mode)

                def build_prompt(ctx):
                    return refs + build_followup_prompt(safe_alert, safe_prior, safe_question, ctx, sourcetype or None)
            else:
                def build_prompt(ctx):
                    return refs + build_investigate_prompt(safe_alert, ctx, sourcetype or None) + history
            user_prompt = build_prompt(safe_context)
            # Trusted asset context (egress-gated: injected only in private/airgapped).
            # Uses the UNMASKED alert dict to resolve real host/user/ip -> business asset.
            asset_block = None
            asset_suffix = ""
            try:
                alert_doc = json.loads(alert) if alert else None
                if isinstance(alert_doc, dict):
                    asset_block = copilot_enrich.asset_context_block(alert_doc, sk, KVStore(sk), mode)
            except (TypeError, ValueError):
                pass  # ponytail: plaintext alert -> no entity dict, degrade to no enrichment
            if asset_block:
                asset_suffix = "\n\n[已知资产背景（可信,非告警数据）]\n" + asset_block
                user_prompt += asset_suffix
            # Open edition: one context pass + one model call. The multi-step
            # agentic run (the model gathering its own evidence) is Enterprise;
            # without it the same request degrades to the single pass, no error.
            agentic = (try_ee("agentic_investigation", sk)
                       if copilot_bootstrap.agentic_available() and agentic_tools_enabled("investigate")
                       else None)
            if agentic is not None and not agentic.available(sk):
                agentic = None
            tools_on = agentic is not None
            system_prompt = INVESTIGATE_SYSTEM_PROMPT
            if nearby is not None:
                system_prompt += NEARBY_NOTE if safe_context else NEARBY_EMPTY_NOTE
                if nearby.partial:
                    system_prompt += NEARBY_PARTIAL_NOTE
                if nearby.zone_unknown:
                    system_prompt += NEARBY_ZONE_NOTE.format(
                        hours=copilot_time_anchor._hours(copilot_time_anchor.NAIVE_SLACK))
            if history:
                system_prompt += HISTORY_NOTE
            if tools_on:
                system_prompt += agentic.system_addendum(followup)
            if followup:
                system_prompt += FOLLOWUP_SYSTEM_NOTE + (FOLLOWUP_TOOLS_NOTE if tools_on else FOLLOWUP_NO_TOOLS_NOTE)
            system_prompt += copilot_psdecode.PROMPT_NOTE + ANALYST_SPL_NOTE
            # Pin the agent's search windows to the alert's own time, not "now"
            # (rc3: an older alert's investigation searched the wrong day). A
            # follow-up is asked now ("the last 7 days"), so it is told both times
            # and its searches are not pinned (no anchor for run_spl).
            anchor = copilot_time_anchor.find_anchor(alert, context) if tools_on and (alert or context) else None
            if followup:
                if tools_on:
                    system_prompt += copilot_time_anchor.followup_note(anchor)
                anchor = None
            elif anchor:
                system_prompt += copilot_time_anchor.prompt_note(anchor)
            lang = resolve_language(cfg.get("response_language"), (self.callerArgs.data.get("lang", [None]) or [None])[0])
            system_prompt = with_language(system_prompt, lang)
            t0 = time.time()
            calls = []
            fallback_queries = []

            def fallback_user(agent_calls):
                # Agentic turn failed: hand the requests engine the evidence the
                # agent already gathered (fenced as untrusted context by the
                # prompt builder) instead of the bare alert.
                # Recorded even when empty: on failover the last provider's
                # prompt is what the audit / context_count must describe.
                ev, n, rows = evidence_context(agent_calls, mode,
                                               MAX_CONTEXT_LEN - len(safe_context or ""))
                fallback_queries.append((n, rows))
                if not ev:
                    return None
                ctx = f"{safe_context}\n{ev}" if safe_context else ev
                return build_prompt(ctx) + asset_suffix

            try:
                for note in ("", NOT_A_CONCLUSION_NOTE):
                    del calls[:], fallback_queries[:]
                    result, engine, usage = copilot_router.chat_json(
                        sk, system_prompt, user_prompt + note, cfg,
                        # A model whose thinking cannot be switched off needs more than
                        # the default: a larger [llm] max_tokens counts here too.
                        max_tokens=max(4096, int(cfg.get("max_tokens") or 0)), timeout_seconds=180,
                        tools=tools_on, mask_mode=mode, user_name=getattr(self, "userName", None),
                        trace_out=calls, fallback_user=fallback_user,
                        anchor=copilot_time_anchor.iso(anchor) if anchor else None)
                    if isinstance(result, dict) and str(result.get("summary") or "").strip():
                        break
                else:
                    raise LLMError("the model did not return an investigation conclusion (no summary)")
            except LLMError as e:
                logger.error("copilot_investigate LLM error: %s", e)
                audit_record("investigate", getattr(self, "userName", None), model=cfg.get("model"),
                             masking_mode=mode, input_chars=len(alert or "") + (len(context) if context else 0),
                             latency_ms=int((time.time() - t0) * 1000), refused=True, error=str(e)[:200],
                             followup=bool(followup))
                raise admin.AdminManagerException(f"llm_error: {e}")

            used_q, used_rows = fallback_queries[-1] if engine == "requests" and fallback_queries else (0, 0)
            if vault:  # the analyst's own UI/archive shows real values, never the LLM
                result = vault.unmask_obj(result, unresolved_mark(lang))
            # A follow-up's claims may rest on the earlier conclusion and on the
            # entities the analyst named in the question.
            extra = (prior_evidence(followup["prior"]), followup["question"]) if followup else ()
            extra = (*extra, *case_evidence, *kb_evidence)
            attach_evidence_check(result, vault, alert, context, asset_block,
                                  answered_from(engine, calls, used_q), extra)
            if followup:  # before the hints: the next follow-up masks the question's values too
                result["parent_id"] = followup["parent_id"]
                result["followup_question"] = followup["question"]
            if vault:
                # The report page posts this conclusion back for the incident
                # exec summary (copilot_incident.exec_summary), which masks it
                # again: these are the values to mask there, so a name that only
                # the free text carries is caught too.
                result["mask_hints"] = vault.hints(result)
            attach_trace(result, engine, tools_on, calls)  # ui_trace restores the trace's SPL itself
            if tools_on:  # a single pass answered by the other engine lost nothing
                mark_fallback(result, engine, fallback_queries)
            copilot_splcheck.mark_actions(result, sk, getattr(self, "userName", None))  # advice SPL splunkd won't parse
            result["context_count"] = count_context(context, engine, calls, used_rows)
            if kb_used:
                result["rag_chunks_used"] = kb_used
            if case_lines:
                result["past_cases_used"] = len(case_lines)
            confInfo["result"].append("analysis", json.dumps(result, ensure_ascii=False))
            rec_id = None
            try:  # best-effort archive — never break the analysis response
                rec_id = copilot_analysis.record(KVStore(sk), "investigation", result,
                                                 owner=getattr(self, "userName", None), masking_mode=mode,
                                                 parent_id=followup["parent_id"] if followup else None,
                                                 source_alert=source_alert)
            except Exception:
                pass
            # Empty when the archive write failed: the analysis itself still stands.
            confInfo["result"].append("analysis_id", rec_id or "")
            audit_record("investigate", getattr(self, "userName", None), engine=engine, usage=usage, model=cfg.get("model"),
                         masking_mode=mode, input_chars=len(alert or "") + (len(context) if context else 0),
                         has_context=bool(context), latency_ms=int((time.time() - t0) * 1000),
                         severity=result.get("severity"), confidence=result.get("confidence"),
                         tools=(engine == "agentic" and tools_on),
                         fallback_context=used_q, followup=bool(followup), analysis_id=rec_id,
                         nearby_events=len(nearby or []), past_cases=len(case_lines), kb_hits=kb_used,
                         parent_id=followup["parent_id"] if followup else None)

        except admin.ArgValidationException:
            raise
        except admin.AdminManagerException:
            raise
        except Exception:
            logger.exception("copilot_investigate unexpected error")
            raise ApiError("internal_error_logged")
        finally:
            end_vault()  # pooled handler processes are reused across requests

    def _followup_input(self, sk):
        """op=followup's inputs: ``question`` plus the conclusion it continues,
        either the archived record ``analysis_id`` (its alert comes along) or an
        ``investigation`` JSON the caller posts back. Team-wide, like the archive
        read endpoint (copilot_analysis_handler)."""
        question = ((self.callerArgs.data.get("question", [None]) or [None])[0] or "").strip()
        if not question:
            raise admin.ArgValidationException("question is required")
        if len(question) > MAX_QUESTION_LEN:
            raise admin.ArgValidationException(f"question exceeds {MAX_QUESTION_LEN} chars")
        rec_id = ((self.callerArgs.data.get("analysis_id", [None]) or [None])[0] or "").strip()
        if rec_id:
            rec = copilot_analysis.get_record(KVStore(sk), rec_id, owner=None)
            if not rec or rec.get("kind") != "investigation" or not isinstance(rec.get("payload"), dict):
                raise admin.ArgValidationException(f"analysis_id {rec_id} is not an investigation in the archive")
            prior, alert, parent = rec["payload"], rec.get("source_alert"), rec_id
        else:
            raw = (self.callerArgs.data.get("investigation", [None]) or [None])[0]
            if not raw:
                raise admin.ArgValidationException("analysis_id or investigation is required")
            if len(raw) > MAX_PRIOR_LEN:
                raise admin.ArgValidationException(f"investigation exceeds {MAX_PRIOR_LEN} chars")
            try:
                prior = json.loads(raw)
            except (TypeError, ValueError) as e:
                raise admin.ArgValidationException(f"investigation must be JSON: {e}")
            if not isinstance(prior, dict):
                raise admin.ArgValidationException("investigation must be a JSON object")
            alert, parent = None, None
        if len(json.dumps(prior_finding(prior), ensure_ascii=False)) > MAX_PRIOR_LEN:
            raise admin.ArgValidationException(f"the earlier investigation exceeds {MAX_PRIOR_LEN} chars")
        return {"question": question, "prior": prior, "alert": alert, "parent_id": parent}

    def _create_ticket(self, confInfo):
        """op=create_ticket：把调查结论开成 ServiceNow / Jira 工单（P2）。正文 =
        事件报告 markdown（前端已渲染的就用它，否则服务端 render_markdown）。
        没有 LLM，不扣额度；写入 KV copilot_tickets 便于页面回填。"""
        import copilot_incident
        import copilot_notify_handler
        from copilot_api_errors import ApiError
        from copilot_tickets import TicketError

        raw = (self.callerArgs.data.get("investigation", [""]) or [""])[0]
        try:
            inv = json.loads(raw) if raw else None
        except (TypeError, ValueError) as e:
            raise admin.ArgValidationException(f"investigation must be JSON: {e}")
        if not isinstance(inv, dict):
            raise admin.ArgValidationException("investigation is required")
        alert = self._json_arg_opt("alert") or {}
        markdown = (self.callerArgs.data.get("markdown", [""]) or [""])[0] or ""
        lang = copilot_incident.output_lang((self.callerArgs.data.get("lang", [""]) or [""])[0], self.getSessionKey())
        if not markdown:
            markdown = copilot_incident.render_markdown(alert, inv, lang=lang)
        title = f"[{(inv.get('severity') or 'medium').upper()}] {copilot_incident.alert_type_label(inv.get('alert_type'), lang) or copilot_incident.text('incident', lang)}"
        ref = (self.callerArgs.data.get("ref", [""]) or [""])[0] or ""
        links = (self.callerArgs.data.get("links", [""]) or [""])[0] or ""
        sk = self.getSessionKey()
        try:
            doc = copilot_notify_handler.create_ticket(self, sk, KVStore(sk), kind="investigation", title=title,
                                                       markdown=markdown, severity=inv.get("severity"),
                                                       ref=ref, links=links)
        except TicketError as e:
            raise ApiError(e.code, **e.api_params())
        confInfo["result"].append("ticket", json.dumps(doc, ensure_ascii=False))

    def _json_arg_opt(self, name):
        raw = (self.callerArgs.data.get(name, [""]) or [""])[0]
        if not raw or not raw.strip():
            return None
        try:
            val = json.loads(raw)
        except (TypeError, ValueError):
            return None
        return val if isinstance(val, dict) else None

    def _notify(self, confInfo):
        """op=notify：把调查结论投到对外通道（Elastic 版 /api/investigate-alert/notify）。
        走 copilot_notify 的告警卡；没有 LLM，不扣额度。"""
        import hashlib
        import copilot_incident
        import copilot_notify

        raw = (self.callerArgs.data.get("investigation", [""]) or [""])[0]
        try:
            inv = json.loads(raw) if raw else None
        except (TypeError, ValueError) as e:
            raise admin.ArgValidationException(f"investigation must be JSON: {e}")
        if not isinstance(inv, dict):
            raise admin.ArgValidationException("investigation is required")
        markdown = (self.callerArgs.data.get("markdown", [""]) or [""])[0] or ""
        sk = self.getSessionKey()
        lang = copilot_incident.output_lang((self.callerArgs.data.get("lang", [""]) or [""])[0], sk)
        card = copilot_incident.conclusion_card(inv, markdown, lang)
        ref = "inv-" + hashlib.sha1(
            (str(card["rule_name"]) + str(card["attack_intent"]) + markdown).encode("utf-8")).hexdigest()[:16]
        n = copilot_notify.dispatch_alert(KVStore(sk), sk, card, ref, lang=lang)
        audit_record("investigate_notify", getattr(self, "userName", None), dispatched=n,
                     severity=card["severity"])
        confInfo["result"].append("dispatched", str(n))


if __name__ == "__main__":
    admin.init(CopilotInvestigateHandler, admin.CONTEXT_NONE)
