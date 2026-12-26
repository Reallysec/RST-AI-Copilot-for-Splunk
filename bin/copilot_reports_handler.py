# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Operational-report endpoint: list archived reports, fetch one, or generate
on demand. Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_reports.

Read + on-demand generate only (no customer-data write), so no capability.write.
The periodic patrol is driven by ee/report_scheduler.py via copilot_tick (Enterprise)."""

import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base
from copilot_api_errors import ApiError
import copilot_reports
from copilot_kvstore import KVStore

logger = logging.getLogger(__name__)


class CopilotReportsHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for arg in ("op", "period", "id", "limit", "start", "end", "title", "markdown", "severity", "lang"):
            self.supportedArgs.addOptArg(arg)

    def handleList(self, confInfo):
        confInfo["result"].append("status", "ready")
        confInfo["result"].append(
            "endpoint", "POST op=list|history|generate|get|to_feishu [period=daily|weekly|monthly] "
                        "[id=<report_id>] [start=<iso>] [end=<iso>] [limit=N] [lang=zh|en]")

    def _license_pill(self):
        """The report's license pill: "active" + tier, or None when there is no
        usable license (the open edition) or under the dev bypass. Manual reports
        are open, so a license fault never blocks one."""
        try:
            lic = self._check_license()
        except Exception:  # noqa: BLE001 — no license / expired: just no pill
            return None
        if not isinstance(lic, dict):
            return None
        return "active" if not lic.get("tier") else f"active · {lic['tier']}"

    def handleCreate(self, confInfo):
        try:
            sk = self.getSessionKey()
            op = (self.callerArgs.data.get("op", ["list"]) or ["list"])[0] or "list"
            self._gate_op(op, write=("generate", "to_feishu"))

            if op == "list":
                confInfo["result"].append("reports", json.dumps(self._list(sk), ensure_ascii=False))
            elif op == "history":
                # the Elastic edition /api/reports/history: archived rows WITH markdown (the list
                # expands inline) + health / security_triage badges.
                confInfo["result"].append("reports", json.dumps(self._history(sk), ensure_ascii=False))
            elif op == "to_feishu":
                confInfo["result"].append("result", json.dumps(self._to_feishu(sk), ensure_ascii=False))
            elif op == "get":
                doc_id = (self.callerArgs.data.get("id", [""]) or [""])[0]
                if not doc_id:
                    raise admin.ArgValidationException("id is required for op=get")
                doc = KVStore(sk).get(copilot_reports.REPORTS_COLL, doc_id) or {}
                doc = copilot_reports.render_archived(doc, self._lang()) if doc else doc
                confInfo["result"].append("report", json.dumps(doc, ensure_ascii=False))
            elif op == "generate":
                period = (self.callerArgs.data.get("period", ["daily"]) or ["daily"])[0] or "daily"
                if period not in copilot_reports.PERIODS:
                    raise admin.ArgValidationException(f"unknown period '{period}'")
                self._enforce_rate_limit()  # generate runs searches — gate it
                start, end = self._epoch_arg("start"), self._epoch_arg("end")
                report = copilot_reports.generate(
                    sk, period, now_epoch=end, start_epoch=start, lang=self._lang(),
                    license_status=self._license_pill())
                # Archive under the current boundary so it also lands in the list.
                # A custom window is a one-off view, not this boundary's report.
                # `id` lets the page re-render it in another UI language (op=get&lang=).
                if start is None:
                    report["id"] = self._archive(sk, period, report)
                confInfo["result"].append("report", json.dumps(report, ensure_ascii=False))
            else:
                raise admin.ArgValidationException(f"unknown op: {op}")

        except admin.ArgValidationException:
            raise
        except admin.AdminManagerException:
            raise
        except ValueError as e:
            raise admin.ArgValidationException(str(e))
        except Exception:
            logger.exception("copilot_reports error")
            raise ApiError("internal_error_logged")

    def _epoch_arg(self, name):
        """ISO-8601 (with or without Z) or epoch seconds -> float; absent -> None."""
        raw = ((self.callerArgs.data.get(name, [""]) or [""])[0] or "").strip()
        if not raw:
            return None
        try:
            return float(raw)
        except ValueError:
            pass
        from datetime import datetime
        try:
            return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
        except ValueError:
            raise admin.ArgValidationException(f"{name} must be ISO-8601 or epoch seconds")

    def _lang(self):
        """UI language of the caller (zh | en); archives re-render into it."""
        return copilot_reports.norm_lang((self.callerArgs.data.get("lang", [""]) or [""])[0])

    def _limit(self, dflt=50, cap=200):
        try:
            limit = int((self.callerArgs.data.get("limit", [str(dflt)]) or [str(dflt)])[0] or dflt)
        except (TypeError, ValueError):
            limit = dflt
        return max(1, min(limit, cap))

    def _history(self, sk):
        period = (self.callerArgs.data.get("period", [""]) or [""])[0] or ""
        q = {"status": "complete"}
        if period:
            q["period"] = period
        rows = KVStore(sk).query(copilot_reports.REPORTS_COLL, query=q, sort="-ts", limit=self._limit(30))
        lang = self._lang()
        out = []
        for r in rows:
            if r.get("status") != "complete":
                continue  # belt and braces: old KV may lack the status filter
            # Archives written before health/security_triage existed get them derived now.
            r.setdefault("health", copilot_reports.health_snapshot(r.get("license_status")))
            r.setdefault("security_triage", copilot_reports.security_triage(r.get("summary")))
            out.append(copilot_reports.render_archived(r, lang))
        return out

    def _to_feishu(self, sk):
        """the Elastic edition /api/report/to-feishu: push an investigation report to the configured
        targets. Splunk version has no Feishu cloud-doc — the markdown is
        trimmed into the alert card; doc_url stays null."""
        import copilot_notify
        title = ((self.callerArgs.data.get("title", [""]) or [""])[0] or "").strip()
        markdown = (self.callerArgs.data.get("markdown", [""]) or [""])[0] or ""
        severity = ((self.callerArgs.data.get("severity", [""]) or [""])[0] or "medium").lower()
        if not title or not markdown.strip():
            raise admin.ArgValidationException("title and markdown are required")
        alert = {"severity": severity, "rule_name": title,
                 "recommendation": markdown[:2000]}  # Feishu cards cap ~30KB; keep the card readable
        import hashlib
        ref = "report:" + hashlib.sha1((title + "\n" + markdown).encode("utf-8")).hexdigest()[:16]
        # Card chrome in the requesting UI's language when sent (the incident
        # report / ops report it carries was rendered in it), else [reports].
        import copilot_incident
        lang = copilot_incident.output_lang((self.callerArgs.data.get("lang", [""]) or [""])[0], sk)
        dispatched = copilot_notify.dispatch_alert(KVStore(sk), sk, alert, ref, lang=lang)
        return {"doc_url": None, "dispatched": dispatched, "errors": []}

    def _list(self, sk):
        rows = KVStore(sk).query(copilot_reports.REPORTS_COLL, sort="-ts", limit=self._limit())
        # Strip the (large) markdown from the list payload; op=get fetches it.
        out = []
        for r in rows:
            if r.get("status") == "pending":
                continue
            out.append({k: v for k, v in r.items() if k not in ("markdown", "activity")})
        return out

    def _archive(self, sk, period, report):
        import time
        key = copilot_reports.boundary_key(period, time.time())
        doc = copilot_reports._archive_doc(period, key, report, "complete", time.time())
        try:
            KVStore(sk).upsert(copilot_reports.REPORTS_COLL, doc["_key"], doc)
            return doc["_key"]
        except Exception:
            logger.warning("copilot_reports archive failed", exc_info=True)
            return None


if __name__ == "__main__":
    admin.init(CopilotReportsHandler, admin.CONTEXT_NONE)
