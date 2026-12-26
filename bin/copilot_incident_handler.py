# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Incident report handler. Accepts an alert + its investigation result, returns
a SOC-shippable Markdown incident report (optionally with an LLM exec summary).
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_incident."""

import json
import logging
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_analysis
import copilot_base
from copilot_api_errors import ApiError
import copilot_incident
from copilot_audit import record as audit_record
from copilot_config import load_llm_config
from copilot_kvstore import KVStore
from ee_loader import load_ee

logger = logging.getLogger(__name__)

MAX_JSON_LEN = 60000


class CopilotIncidentHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for arg in ("alert", "investigation", "want_exec", "op", "title", "markdown", "severity", "ref", "links",
                    "lang"):
            self.supportedArgs.addOptArg(arg)

    def handleList(self, confInfo):
        confInfo["result"].append("status", "ready")
        confInfo["result"].append("endpoint", "POST alert=<json> investigation=<json> [want_exec=true]")

    def handleCreate(self, confInfo):
        try:
            self._require_capability(copilot_base.CAP_WRITE)
            if (self.callerArgs.data.get("op", [""]) or [""])[0] == "create_ticket":
                # P2: open a ServiceNow / Jira ticket from an already-rendered report
                # (ops report or incident report). No LLM, no license gate.
                import copilot_notify_handler
                from copilot_tickets import TicketError
                a = lambda k: (self.callerArgs.data.get(k, [""]) or [""])[0]  # noqa: E731
                sk = self.getSessionKey()
                try:
                    doc = copilot_notify_handler.create_ticket(self, sk, KVStore(sk), kind="report",
                                                               title=a("title"), markdown=a("markdown"),
                                                               severity=a("severity"), ref=a("ref"), links=a("links"))
                except TicketError as e:
                    raise ApiError(e.code, **e.api_params())
                confInfo["result"].append("ticket", json.dumps(doc, ensure_ascii=False))
                return
            self._require_feature('incident_report')
            ee = load_ee("incident_report", self)
            investigation = self._json_arg("investigation", required=True)
            alert = self._json_arg("alert", required=False) or {}
            want_exec = (self.callerArgs.data.get("want_exec", ["true"]) or ["true"])[0] != "false"

            sk = self.getSessionKey()
            cfg = load_llm_config(sk) if want_exec else None
            if want_exec:
                self._enforce_rate_limit()  # exec summary is an LLM call
            t0 = time.time()
            # The requesting UI's language, else [reports] language (output_lang).
            lang = copilot_incident.output_lang((self.callerArgs.data.get("lang", [""]) or [""])[0], sk)
            report = ee.generate_for(self, sk, alert, investigation, want_exec=want_exec, cfg=cfg, lang=lang)

            confInfo["result"].append("title", report["title"])
            confInfo["result"].append("markdown", report["markdown"])
            confInfo["result"].append("exec_summary", report["exec_summary"])
            try:  # best-effort archive (investigation-shaped, so _derive works)
                # Titled in the report's language, like the report itself: an
                # archived en investigation can carry a zh taxonomy alert_type.
                archived = dict(investigation, alert_type=copilot_incident.alert_type_label(
                    investigation.get("alert_type"), lang))
                copilot_analysis.record(KVStore(sk), "incident", archived,
                                        owner=getattr(self, "userName", None))
            except Exception:
                pass
            # usage= is what puts this call's tokens in sourcetype=copilot:audit;
            # without it the monthly budget in copilot_usage under-counts every
            # incident report. Same contract as every other LLM-calling handler.
            audit_record("incident_report", getattr(self, "userName", None),
                         alert_type=investigation.get("alert_type"),
                         severity=investigation.get("severity"), want_exec=want_exec,
                         usage=report.get("usage"),
                         model=(cfg or {}).get("model") if want_exec else None,
                         latency_ms=int((time.time() - t0) * 1000))

        except admin.ArgValidationException:
            raise
        except admin.AdminManagerException:
            raise
        except Exception:
            logger.exception("copilot_incident error")
            raise ApiError("internal_error_logged")

    def _json_arg(self, name, *, required):
        raw = (self.callerArgs.data.get(name, [""]) or [""])[0]
        if not raw or not raw.strip():
            if required:
                raise admin.ArgValidationException(f"{name} is required")
            return None
        if len(raw) > MAX_JSON_LEN:
            raise admin.ArgValidationException(f"{name} exceeds {MAX_JSON_LEN} chars")
        try:
            val = json.loads(raw)
        except (TypeError, ValueError) as e:
            raise admin.ArgValidationException(f"{name} must be JSON: {e}")
        if not isinstance(val, dict):
            raise admin.ArgValidationException(f"{name} must be a JSON object")
        return val


if __name__ == "__main__":
    admin.init(CopilotIncidentHandler, admin.CONTEXT_NONE)
