# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Audit query handler — lists recent copilot AI-call audit events from
index=_internal sourcetype=copilot:audit. No LLM.
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_audit."""

import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base
from copilot_api_errors import ApiError

from copilot_schema import oneshot

logger = logging.getLogger(__name__)

MAX_ROWS = 200


class CopilotAuditHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for a in ("limit", "op", "from_ts", "to_ts", "action", "user", "target_index",
                  "outcome", "rating", "size", "offset"):
            self.supportedArgs.addOptArg(a)

    def handleList(self, confInfo):
        # op=events → 服务端聚合 + 分页（Elastic 版 /api/audit/events 的等价物）。无 op → 状态探测。
        data = self.callerArgs.data if self.callerArgs and self.callerArgs.data else {}
        params = {k: (v[0] if isinstance(v, list) and v else v) for k, v in data.items()}
        if params.get("op") == "events":
            try:
                import copilot_audit_events
                result = copilot_audit_events.events(self.getSessionKey(), params)
            except Exception:
                logger.exception("copilot_audit events failed")
                raise ApiError("internal_error_logged")
            confInfo["result"].append("events", json.dumps(result, ensure_ascii=False))
            return
        confInfo["result"].append("status", "ready")
        confInfo["result"].append("endpoint", "GET op=events [from_ts to_ts action user target_index outcome rating size offset] · POST [limit=N]")

    def handleCreate(self, confInfo):
        try:
            raw_limit = (self.callerArgs.data.get("limit", [None]) or [None])[0]
            try:
                limit = max(1, min(MAX_ROWS, int(raw_limit))) if raw_limit else 50
            except (TypeError, ValueError):
                limit = 50

            spl = (
                "search index=_internal sourcetype=copilot:audit earliest=-7d "
                "| eval _t=strftime(_time, \"%Y-%m-%d %H:%M:%S\") "
                "| table _t user operation engine model masking_mode refused confidence latency_ms severity rule_type error "
                f"| head {limit}"
            )
            try:
                rows = oneshot(self.getSessionKey(), spl, count=limit)
            except Exception as e:
                raise admin.AdminManagerException(f"search_failed: {e}")

            confInfo["result"].append("rows", json.dumps(rows, ensure_ascii=False))
            confInfo["result"].append("count", str(len(rows)))

        except admin.AdminManagerException:
            raise
        except Exception:
            logger.exception("copilot_audit error")
            raise ApiError("internal_error_logged")


if __name__ == "__main__":
    admin.init(CopilotAuditHandler, admin.CONTEXT_NONE)
