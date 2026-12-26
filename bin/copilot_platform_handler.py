# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Platform check-up endpoint (the Elastic edition ``platform_ops_routes.py`` equivalent).
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_platform.

GET  op=checkup    run every check, return report (deterministic, no LLM, no licence gate)
POST op=interpret  re-run the checks + LLM cross-check reading (licence + rate limit)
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
import copilot_platform
import copilot_router
import copilot_spl_advisor
from copilot_api_errors import ApiError
from copilot_audit import record as audit_record
from copilot_config import get_masking_mode, load_llm_config
from copilot_masking import mask_doc
from copilot_llm import LLMError
from copilot_prompts import resolve_language, with_language
import platform_ops_core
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
        for a in ("op", "lang", "days", "top", "spl", "savedsearch", "runs", "total_s", "scan_efficiency"):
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

    def _run(self, sk):
        def rest_json(path):
            _r, content = rest.simpleRequest(path + "?output_mode=json", sessionKey=sk,
                                             method="GET", raiseAllErrors=True)
            return json.loads(content)

        return copilot_platform.run_all(rest_json, lambda spl: oneshot(sk, spl, count=50), self._conf(sk))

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
            if op != "interpret":
                raise admin.ArgValidationException(f"unknown op: {op}")
            self._enforce_rate_limit()
            sk = self.getSessionKey()
            user = getattr(self, "userName", None)
            t0 = time.time()
            report = self._run(sk)
            problems = copilot_platform.problem_checks(report)
            if not problems:
                reading = {"conclusion": "各项检查正常，未发现需要处理的问题。", "actions": [],
                           "degraded": False, "rag_chunks_used": 0}
            else:
                reading = self._interpret(sk, user, report, problems, t0)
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
        # RAG：客户知识库里可能记着「这个数据源周末停机」之类的背景。
        refs, rag_used = "", 0
        try:
            import copilot_kb
            hits = copilot_kb.retrieve(sk, copilot_platform.retrieval_query(problems), k=3, user=user)
            refs, rag_used = copilot_kb.reference_block(hits, mode), len(hits)
        except Exception:  # noqa: BLE001 — 检索失败不是解读的错
            pass
        lang = resolve_language(cfg.get("response_language"), self._arg("lang"))
        system_prompt = with_language(platform_ops_core.PLATFORM_INTERPRET_SYSTEM_PROMPT + ANALYST_SPL_NOTE, lang)
        user_prompt = platform_ops_core.build_platform_interpret_prompt(mask_doc(report, mode), refs)
        try:
            result, engine, usage = copilot_router.chat_json(
                sk, system_prompt, user_prompt, cfg, max_tokens=4096, timeout_seconds=120,
                tools=False, mask_mode=mode, user_name=user)
            reading = copilot_platform.normalize_interpretation(result)
            reading["degraded"] = False
        except (LLMError, ValueError, TypeError) as e:
            logger.warning("copilot_platform interpret LLM failed, degrading: %s", e)
            reading = copilot_platform.fallback_interpretation(problems)
            reading["degraded"] = True
            engine, usage = None, None
        reading["rag_chunks_used"] = rag_used
        audit_record("platform_interpret", user, engine=engine, usage=usage, model=cfg.get("model"),
                     verdict=report["verdict"], degraded=reading["degraded"], rag_chunks_used=rag_used,
                     latency_ms=int((time.time() - t0) * 1000))
        return reading


if __name__ == "__main__":
    admin.init(CopilotPlatformHandler, admin.CONTEXT_NONE)
