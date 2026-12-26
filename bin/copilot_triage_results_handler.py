# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Endpoint for auto-triage runs (the copilot_autotriage alert action's KV
write-back). Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_triage_results.

POST (default / op=list) -> recent runs. POST op=run_now rule_name=<deployed
detection rule> triages that rule's current results on demand (same pipeline as
the alert action), so an analyst need not wait for the schedule to fire.
Both paths are license-gated; run_now additionally refuses any saved search this
app didn't deploy (eai:acl.app guard, mirrors copilot_deploy_handler)."""

import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin
import splunk.rest as rest

import copilot_base
from copilot_api_errors import ApiError
import copilot_triage_results

logger = logging.getLogger(__name__)

APP_NAME = "rst_splunk_ai_copilot"
_MAX_ROWS = 2000


class CopilotTriageResultsHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        # NOTE: do not register "name" — admin_external auto-provides it.
        for a in ("limit", "op", "rule_name", "ts", "cluster_id", "action",
                  "rule_stats", "lang"):  # op=suggest（降噪建议）
            self.supportedArgs.addOptArg(a)

    def _arg(self, key, default=""):
        vals = self.callerArgs.data.get(key) if self.callerArgs and self.callerArgs.data else None
        return (vals[0] if vals else default) if vals else default

    def handleList(self, confInfo):
        # op=noise_stats：按规则的处置统计 / FP 率（降噪面板）。只读、不花 LLM，
        # 无许可闸；数据源与阈值见 copilot_noise。
        if self._arg("op") == "noise_stats":
            try:
                import copilot_noise
                sk = self.getSessionKey()
                out = copilot_noise.stats(sk, self._conf_stanza(sk, "noise"), self._notable_index(sk))
                confInfo["result"].append("stats", json.dumps(out, ensure_ascii=False))
            except Exception:
                logger.exception("copilot_triage_results noise_stats error")
                raise ApiError("internal_error_logged")
            return
        confInfo["result"].append("status", "ready")
        confInfo["result"].append("endpoint", "POST [limit=N] | op=run_now rule_name=<rule> | GET op=noise_stats")

    def _conf_stanza(self, sk, stanza) -> dict:
        import splunk.entity as entity
        try:
            return dict(entity.getEntity("configs/conf-copilot", stanza, namespace=APP_NAME,
                                         owner="nobody", sessionKey=sk))
        except Exception:
            return {}

    def _notable_index(self, sk) -> str:
        import copilot_alerts
        return copilot_alerts.index_name(self._conf_stanza(sk, "alerts"))

    def handleCreate(self, confInfo):
        try:
            sk = self.getSessionKey()
            op = self._arg("op", "list")
            self._gate_op(op, write=("run_now", "action", "suggest"))
            if op == "run_now":
                self._run_now(sk, confInfo)
                return
            if op == "action":
                self._record_action(confInfo)
                return
            if op == "suggest":
                self._suggest(sk, confInfo)
                return
            try:
                limit = int(self._arg("limit", "100") or 100)
            except (TypeError, ValueError):
                limit = 100
            runs = copilot_triage_results.list_runs(sk, limit=limit)
            confInfo["result"].append("runs", json.dumps(runs, ensure_ascii=False))
        except (admin.AdminManagerException, admin.ArgValidationException):
            raise
        except Exception:
            logger.exception("copilot_triage_results error")
            raise ApiError("internal_error_logged")

    def _suggest(self, sk, confInfo):
        """op=suggest rule_name= rule_stats=<json 那一行统计>：LLM 出阈值 / 抑制 /
        排除三类建议，每条附真实数据算出的「修后少多少条」。分析员可用（写档），
        真正改 saved search 在 copilot_deploy op=suppress_apply（admin）。"""
        import time as _time
        import copilot_noise
        from copilot_audit import record as audit_record
        from copilot_llm import LLMError

        rule = self._arg("rule_name").strip()
        if not rule:
            raise admin.ArgValidationException("rule_name is required for op=suggest")
        try:
            rule_stats = json.loads(self._arg("rule_stats") or "{}")
            if not isinstance(rule_stats, dict):
                raise ValueError
        except ValueError:
            raise admin.ArgValidationException("rule_stats must be a JSON object")
        self._enforce_rate_limit()
        days = int(copilot_noise.thresholds(self._conf_stanza(sk, "noise"))["days"])
        user = getattr(self, "userName", None)
        t0 = _time.time()
        try:
            result, engine, usage = copilot_noise.suggest(sk, rule, rule_stats, days, user,
                                                          self._arg("lang") or None)
        except LLMError as e:
            audit_record("noise_suggest", user, rule=rule, refused=True, error=str(e)[:200],
                         latency_ms=int((_time.time() - t0) * 1000))
            raise admin.AdminManagerException(f"llm_error: {e}")
        audit_record("noise_suggest", user, rule=rule, engine=engine, usage=usage,
                     suggestions=len(result["suggestions"]), latency_ms=int((_time.time() - t0) * 1000))
        confInfo["result"].append("result", json.dumps(result, ensure_ascii=False))

    _ACTIONS = ("ack", "dismiss", "reset")

    def _record_action(self, confInfo):
        """op=action：给某 run 的某簇标 ack/dismiss（reset=撤销）。走 triage_action 审计事件，
        无 KV 写、无新集合；case_key 由后端 action_key 统一构造，杜绝前后端格式漂移。"""
        from copilot_audit import record as audit_record
        ts = self._arg("ts").strip()
        cluster_id = self._arg("cluster_id").strip()
        action = self._arg("action").strip()
        if not ts or not cluster_id:
            raise admin.ArgValidationException("ts and cluster_id are required")
        if action not in self._ACTIONS:
            raise admin.ArgValidationException("action must be ack|dismiss|reset")
        self._enforce_rate_limit()
        audit_record("triage_action", getattr(self, "userName", None),
                     case_key=copilot_triage_results.action_key(ts, cluster_id), status=action)
        confInfo["result"].append("ok", "true")

    def _assert_app_owned(self, sk, name):
        """Refuse to run a saved search this app didn't deploy (same guard as deploy)."""
        try:
            _resp, content = rest.simpleRequest(
                "/servicesNS/nobody/%s/saved/searches/%s?output_mode=json" % (APP_NAME, name),
                sessionKey=sk, method="GET", raiseAllErrors=True)
            entry = (json.loads(content).get("entry") or [{}])[0]
            if (entry.get("acl") or {}).get("app") == APP_NAME:
                return
        except Exception as e:
            if "404" in str(e) or "not found" in str(e).lower():
                raise admin.ArgValidationException("saved search not found: %s" % name)
            raise
        raise admin.ArgValidationException("'%s' 不是本应用部署的检测规则，拒绝触发" % name)

    def _run_now(self, sk, confInfo):
        import copilot_autotriage
        from copilot_schema import oneshot

        rule = self._arg("rule_name").strip()
        if not rule:
            raise admin.ArgValidationException("rule_name is required for op=run_now")
        # Gate the expensive path (savedsearch over 2000 rows + LLM) — every other
        # dispatch here rate-limits; run_now must too, or it's an unbounded cost/DoS hole.
        self._enforce_rate_limit()
        self._assert_app_owned(sk, rule)

        # `| savedsearch` runs the rule exactly as it fires (its own search + time
        # window) so a manual trigger matches the scheduled behavior.
        spl = '| savedsearch "%s"' % rule.replace('"', '\\"')
        rows = oneshot(sk, spl, count=_MAX_ROWS)
        owner = getattr(self, "userName", None) or "manual"
        summary = copilot_autotriage.triage_alert_rows(sk, rule, owner, rows, {})
        runs = copilot_triage_results.list_runs(sk, limit=100)
        confInfo["result"].append("ran", json.dumps(
            summary or {"total_alerts": 0, "total_clusters": 0, "search_name": rule},
            ensure_ascii=False))
        confInfo["result"].append("runs", json.dumps(runs, ensure_ascii=False))


if __name__ == "__main__":
    admin.init(CopilotTriageResultsHandler, admin.CONTEXT_NONE)
