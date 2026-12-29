# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Platform check-up endpoint (the Elastic edition ``platform_ops_routes.py`` equivalent).
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_platform.

GET  op=checkup    run every check, return report (deterministic, no LLM, no licence gate)
POST op=interpret  re-run the checks + LLM cross-check reading (licence + rate limit)
POST op=troubleshoot flow=data|alert|slow [index sourcetype host | savedsearch | spl] [lang]
     guided steps from cause to symptom (rules only, no LLM)
GET  op=slow_searches [days top]   Top-N slow searches from _audit + scheduler skip ratio
POST op=advise spl= [runs total_s scan_efficiency]  rewrite + verified counts (licence)
POST op=apply savedsearch= spl=    write the rewrite into the saved search (admin; backup first)
POST op=revert savedsearch=        restore the backup taken by apply (admin)

interpret re-runs the checks instead of accepting a report from the client: a
client-supplied report would be caller-controlled text going straight into the
prompt. Both come back so the reading always matches the findings shown.
"""

import json
import logging
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin
import splunk.entity as entity
import splunk.rest as rest

import copilot_base
import copilot_bootstrap
import copilot_platform
import copilot_router
import copilot_spl_advisor
import copilot_troubleshoot
from copilot_api_errors import ApiError
from copilot_audit import record as audit_record
from copilot_config import agentic_tools_enabled, get_masking_mode, load_llm_config
from copilot_investigate_handler import attach_trace, evidence_context
from copilot_masking import begin_vault, end_vault, mask_doc, unresolved_mark
from copilot_llm import LLMError
from copilot_prompts import resolve_language, with_language
import platform_ops_core
from ee_loader import try_ee
from copilot_schema import oneshot
from copilot_toolguard import ANALYST_SPL_NOTE

logger = logging.getLogger(__name__)

APP_NAME = "rst_splunk_ai_copilot"



def advisor_backup(existing, current: str, new_spl: str, user: str) -> dict:
    """The backup an SPL rewrite stores before it edits a saved search.

    A second apply on a search that still holds our previous rewrite must keep
    the first backup, or Revert "restores" the rewrite and the original SPL is
    gone (the Apply button comes back after the advice row is collapsed and
    reopened). Only when the search changed since our last apply (someone edited
    it by hand) is its current SPL the new thing to go back to. Backups written
    before `applied` was recorded are kept as they are."""
    if isinstance(existing, dict) and existing.get("spl"):
        applied = existing.get("applied")
        if applied is None or applied == current:
            return {**existing, "applied": new_spl}
    return {"spl": current, "applied": new_spl, "by": user, "ts": time.time()}

class CopilotPlatformHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for a in ("op", "lang", "days", "top", "spl", "savedsearch", "runs", "total_s", "scan_efficiency",
                  "flow", "index", "sourcetype", "host", "deep"):
            self.supportedArgs.addOptArg(a)

    def _arg(self, key, default=None):
        vals = self.callerArgs.data.get(key) if self.callerArgs and self.callerArgs.data else None
        v = vals[0] if vals else None
        return v.strip() if isinstance(v, str) and v.strip() else default

    def _conf(self, sk):
        try:
            return dict(entity.getEntity("configs/conf-copilot", "platform", namespace=APP_NAME,
                                         owner="nobody", sessionKey=sk))
        except Exception:  # noqa: BLE001 — stanza optional
            return {}

    def _ui_lang(self):
        return resolve_language("", self._arg("lang"))

    def _troubleshoot(self, sk):
        flow, t0 = self._arg("flow", ""), time.time()
        args = {k: self._arg(k, "") for k in ("index", "sourcetype", "host", "savedsearch", "spl")}
        try:
            report = copilot_troubleshoot.run_live(sk, flow, args, self._conf(sk), self._ui_lang())
        except copilot_troubleshoot.BadInput as e:
            raise ApiError("troubleshoot_bad_target", value=str(e)[:80])
        audit_record("platform_troubleshoot", getattr(self, "userName", None), flow=flow,
                     verdict=report["verdict"], culprit=report["culprit"],
                     latency_ms=int((time.time() - t0) * 1000))
        return report

    def _run(self, sk):
        def rest_json(path):
            _r, content = rest.simpleRequest(f"{path}{'&' if '?' in path else '?'}output_mode=json&count=0", sessionKey=sk,
                                             method="GET", raiseAllErrors=True)
            return json.loads(content)

        return copilot_platform.run_all(rest_json, lambda spl: oneshot(sk, spl, count=50), self._conf(sk),
                                        lang=self._ui_lang())

    # ------------------------------------------------------------------
    def handleList(self, confInfo):
        try:
            op = self._arg("op", "checkup")
            sk = self.getSessionKey()
            if op == "slow_searches":
                r = copilot_spl_advisor.slow_searches(
                    lambda spl: oneshot(sk, spl, count=0),
                    days=int(self._arg("days", "7")), top=int(self._arg("top", "20")))
                confInfo["result"].append("result", json.dumps(r, ensure_ascii=False))
                return
            if op != "checkup":
                raise admin.ArgValidationException(f"unknown op: {op}")
            t0 = time.time()
            report = self._run(sk)
            confInfo["result"].append("report", json.dumps(report, ensure_ascii=False))
            audit_record("platform_checkup", getattr(self, "userName", None),
                         verdict=report["verdict"], counts=report["counts"],
                         latency_ms=int((time.time() - t0) * 1000))
        except (admin.ArgValidationException, admin.AdminManagerException):
            raise
        except Exception:
            logger.exception("copilot_platform checkup error")
            raise ApiError("internal_error_logged")

    # ------------------------------------------------------------------
    def handleCreate(self, confInfo):
        try:
            op = self._arg("op", "interpret")
            self._gate_op(op, admin=("apply", "revert"))
            if op == "advise":
                return self._advise(confInfo)
            if op in ("apply", "revert"):
                return self._apply(confInfo, revert=(op == "revert"))
            if op == "troubleshoot":  # POST: the SPL stays out of the access log
                self._enforce_rate_limit()
                report = self._troubleshoot(self.getSessionKey())
                confInfo["result"].append("report", json.dumps(report, ensure_ascii=False))
                return
            if op != "interpret":
                raise admin.ArgValidationException(f"unknown op: {op}")
            self._enforce_rate_limit()
            sk = self.getSessionKey()
            user = getattr(self, "userName", None)
            t0 = time.time()
            report = self._run(sk)
            problems = copilot_platform.problem_checks(report)
            if not problems:
                reading = {"conclusion": ("All checks passed. Nothing needs attention." if self._ui_lang() == "en"
                                          else "各项检查正常，未发现需要处理的问题。"), "actions": [],
                           "degraded": False, "rag_chunks_used": 0}
            else:
                try:
                    reading = self._interpret(sk, user, report, problems, t0)
                finally:
                    end_vault()  # pooled handler processes are reused across requests
            confInfo["result"].append("report", json.dumps(report, ensure_ascii=False))
            confInfo["result"].append("interpretation", json.dumps(reading, ensure_ascii=False))
        except (admin.ArgValidationException, admin.AdminManagerException):
            raise
        except Exception:
            logger.exception("copilot_platform interpret error")
            raise ApiError("internal_error_logged")

    # ------------------------------------------------------------------
    # SPL advisor
    # ------------------------------------------------------------------
    def _advise(self, confInfo):
        self._enforce_rate_limit()
        sk = self.getSessionKey()
        user = getattr(self, "userName", None)
        spl = self._arg("spl", "")
        if not spl:
            raise admin.ArgValidationException("spl is required")
        t0 = time.time()
        import copilot_splexplain
        stats = {k: self._arg(k) for k in ("runs", "total_s", "scan_efficiency")}
        result, engine, usage = copilot_splexplain.explain_spl(
            sk, spl, user, lang=self._arg("lang"), runtime_stats=stats)
        opt = result.get("optimized_spl") or spl
        window = self._conf(sk).get("verify_window") or "-24h"
        verified = copilot_spl_advisor.verify_rewrite(
            lambda q, w: oneshot(sk, q, count=1, earliest=w), spl, opt, window=window)
        result["verified"] = verified
        confInfo["result"].append("result", json.dumps(result, ensure_ascii=False))
        audit_record("spl_advise", user, engine=engine, usage=usage,
                     estimated_gain=result.get("estimated_gain"), count_equal=verified.get("count_equal"),
                     latency_ms=int((time.time() - t0) * 1000))

    # apply writes the rewrite into whichever namespace owns the saved search
    # (the slow one may live in any app / user); the previous SPL goes to
    # copilot_state kind=advisor_backup so revert is one click, not a git dig.
    def _apply(self, confInfo, revert=False):
        from copilot_kvstore import KVStore
        from copilot_preview import is_read_only
        from copilot_state_handler import state_get, state_put
        sk = self.getSessionKey()
        user = getattr(self, "userName", None) or "nobody"
        name = self._arg("savedsearch", "")
        if not name:
            raise admin.ArgValidationException("savedsearch is required")
        _r, content = rest.simpleRequest(f"/servicesNS/-/-/saved/searches/{name}?output_mode=json",
                                         sessionKey=sk, method="GET", raiseAllErrors=True)
        entry = json.loads(content)["entry"][0]
        edit_path = entry["links"]["edit"]
        current = entry["content"].get("search", "")
        kv = KVStore(sk)
        if revert:
            backup = state_get(kv, "nobody", "advisor_backup", name)
            if not backup or not backup.get("spl"):
                raise ApiError("advisor_no_backup", savedsearch=name)
            new_spl = backup["spl"]
        else:
            new_spl = self._arg("spl", "")
            if not new_spl:
                raise admin.ArgValidationException("spl is required")
            ok, reason = is_read_only(new_spl)
            if not ok:
                raise ApiError("deploy_rejected", reason=reason)
            backup = advisor_backup(state_get(kv, "nobody", "advisor_backup", name), current, new_spl, user)
            state_put(kv, "nobody", "advisor_backup", name, json.dumps(backup))
        rest.simpleRequest(edit_path, sessionKey=sk, method="POST",
                           postargs={"search": new_spl}, raiseAllErrors=True)
        audit_record("spl_revert" if revert else "spl_apply", user, saved_search=name)
        confInfo["result"].append("ok", "true")
        confInfo["result"].append("savedsearch", name)
        confInfo["result"].append("spl", new_spl)

    def _interpret(self, sk, user, report, problems, t0):
        cfg = load_llm_config(sk)
        # The check-up carries peer hosts/IPs and raw probe error text; the LLM
        # gets a masked copy (same [masking] mode as every other path), the UI
        # keeps the raw report. KB refs are masked the same way.
        mode = get_masking_mode(sk)
        # The model running its own searches is the Enterprise multi-step agent. Only
        # on request: this page interprets by itself, and that must stay one call.
        agentic = (try_ee("agentic_investigation", sk)
                   if copilot_bootstrap.agentic_available() and agentic_tools_enabled("platform") else None)
        can_dig = agentic is not None and agentic.available(sk)
        deep = can_dig and self._arg("deep") == "1"
        vault = begin_vault(mode)  # numbered placeholders the searches and the answer can restore
        # RAG：客户知识库里可能记着「这个数据源周末停机」之类的背景。
        refs, rag_used = "", 0
        try:
            import copilot_kb
            hits = copilot_kb.retrieve(sk, copilot_platform.retrieval_query(problems), k=3, user=user)
            refs, rag_used = copilot_kb.reference_block(hits, mode), len(hits)
        except Exception:  # noqa: BLE001 — 检索失败不是解读的错
            pass
        lang = resolve_language(cfg.get("response_language"), self._arg("lang"))
        system_prompt = with_language(platform_ops_core.PLATFORM_INTERPRET_SYSTEM_PROMPT
                                      + (platform_ops_core.PLATFORM_DIG_NOTE if deep else "") + ANALYST_SPL_NOTE, lang)
        user_prompt = platform_ops_core.build_platform_interpret_prompt(mask_doc(report, mode), refs)
        calls = []

        def searched(agent_calls):  # the agent failed: answer from what it already found
            found, _n, _rows = evidence_context(agent_calls, mode)
            return found and platform_ops_core.build_platform_interpret_prompt(mask_doc(report, mode), refs, found)
        try:
            result, engine, usage = copilot_router.chat_json(
                sk, system_prompt, user_prompt, cfg, max_tokens=4096, timeout_seconds=180 if deep else 120,
                tools=deep, mask_mode=mode, user_name=user, trace_out=calls, fallback_user=searched)
            if vault:
                result = vault.unmask_obj(result, unresolved_mark(lang))
            reading = copilot_platform.normalize_interpretation(result)
            reading["degraded"] = False
            attach_trace(reading, engine, deep, calls)
        except (LLMError, ValueError, TypeError) as e:
            logger.warning("copilot_platform interpret LLM failed, degrading: %s", e)
            reading = copilot_platform.fallback_interpretation(problems, self._ui_lang())
            reading["degraded"] = True
            engine, usage = None, None
        reading["rag_chunks_used"] = rag_used
        reading["can_dig"] = can_dig and not reading.get("agentic")
        audit_record("platform_interpret", user, engine=engine, usage=usage, model=cfg.get("model"),
                     verdict=report["verdict"], degraded=reading["degraded"], rag_chunks_used=rag_used,
                     deep=deep or None, searches=len(calls) if deep else None,
                     latency_ms=int((time.time() - t0) * 1000))
        return reading


if __name__ == "__main__":
    admin.init(CopilotPlatformHandler, admin.CONTEXT_NONE)
