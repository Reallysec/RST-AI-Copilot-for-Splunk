# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Analysis archive read endpoint — list past investigation/triage/incident
results, or fetch one in full. Team-wide: the archive is a shared SOC record,
so every analyst sees every analysis (owner is stored for attribution only, not
used to hide records). Endpoint access is gated by app RBAC.
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_analysis."""

import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base
from copilot_api_errors import ApiError

import copilot_analysis
from copilot_kvstore import KVStore

logger = logging.getLogger(__name__)


class CopilotAnalysisHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for arg in ("op", "kind", "id", "limit", "before", "before_key", "q"):
            self.supportedArgs.addOptArg(arg)

    def _arg(self, name, default=None):
        return (self.callerArgs.data.get(name, [default]) or [default])[0] or default

    def handleList(self, confInfo):
        # GET -> recent records for this user.
        try:
            sk = self.getSessionKey()
            kind = self._arg("kind")
            try:
                limit = int(self._arg("limit", "50"))
            except (TypeError, ValueError):
                limit = 50
            try:
                before = float(self._arg("before")) if self._arg("before") else None
            except (TypeError, ValueError):
                before = None
            # Team-wide read: the archive is a shared SOC record (owner is stored
            # for attribution + shown, but not used to hide analyses between
            # analysts). Endpoint access is already gated by app RBAC.
            res = copilot_analysis.list_records(KVStore(sk), kind=kind, limit=limit, owner=None,
                                                before=before, q=self._arg("q"),
                                                before_key=self._arg("before_key") if before is not None else None)
            confInfo["result"].append("records", json.dumps(res["records"], ensure_ascii=False))
            confInfo["result"].append("total", str(res["total"]))
        except Exception:
            logger.exception("copilot_analysis list error")
            raise ApiError("internal_error_logged")

    def handleCreate(self, confInfo):
        try:
            op = (self.callerArgs.data.get("op", ["get"]) or ["get"])[0]
            sk = self.getSessionKey()
            if op == "get":
                rec_id = (self.callerArgs.data.get("id", [""]) or [""])[0]
                if not rec_id:
                    raise admin.ArgValidationException("id is required")
                rec = copilot_analysis.get_record(KVStore(sk), rec_id, owner=None)  # team-wide (see handleList)
                if rec:
                    # The raw alert is kept for follow-ups (op=followup) only: it
                    # can carry fields masking redacts and the conclusion never shows.
                    rec.pop("source_alert", None)
                confInfo["result"].append("record", json.dumps(rec or {}, ensure_ascii=False))
            else:
                raise admin.ArgValidationException(f"unknown op: {op}")
        except admin.ArgValidationException:
            raise
        except admin.AdminManagerException:
            raise
        except Exception:
            logger.exception("copilot_analysis get error")
            raise ApiError("internal_error_logged")


if __name__ == "__main__":
    admin.init(CopilotAnalysisHandler, admin.CONTEXT_NONE)
