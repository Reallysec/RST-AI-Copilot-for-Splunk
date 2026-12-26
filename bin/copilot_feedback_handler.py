# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Feedback handler — records a thumbs up/down on a generated result as a
`feedback` audit event. Pure telemetry for output quality: no license gate,
any authenticated user. Exposed at
/servicesNS/-/rst_splunk_ai_copilot/admin/copilot_feedback."""

import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base
from copilot_audit import record as audit_record

logger = logging.getLogger(__name__)

_RATINGS = ("up", "down")
_REVIEW_STATUS = ("reviewed", "ignored", "reset")


def _arg(data, key, maxlen):
    v = (data.get(key, [None]) or [None])[0]
    return (str(v)[:maxlen] if v else "")


class CopilotFeedbackHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for a in ("capability", "rating", "thread_id", "detail", "op", "days", "limit",
                  "case_key", "status"):
            self.supportedArgs.addOptArg(a)

    def handleList(self, confInfo):
        # op=list → 只读差评复审队列（over audit，无 KV 写 → 无 capability.write，
        # 应用 RBAC 治理）。无 op → 保留原状态探测响应，向后兼容。
        data = self.callerArgs.data if self.callerArgs and self.callerArgs.data else {}
        op = (data.get("op", [None]) or [None])[0]
        if op in ("list", "downvotes", "review"):
            try:
                import copilot_feedback
                result = copilot_feedback.overview(
                    self.getSessionKey(),
                    days=_arg(data, "days", 8) or "30",
                    rating=_arg(data, "rating", 8) or "down",
                    limit=_arg(data, "limit", 8) or "200",
                )
                confInfo["result"].append("feedback", json.dumps(result, ensure_ascii=False))
            except Exception as e:
                logger.exception("feedback review failed")
                raise admin.InternalException(str(e))
            return
        confInfo["result"].append("status", "ready")
        confInfo["result"].append("endpoint", "POST capability=<op> rating=up|down · GET op=list days= limit=")

    def handleCreate(self, confInfo):
        try:
            # Rate-limit (but do NOT license-gate): feedback is telemetry on the
            # caller's own actions and should work even if the license lapsed —
            # but an unbounded write would let any authed user flood the audit
            # index with spoofed-attribution events.
            self._enforce_rate_limit()
            data = self.callerArgs.data
            # op=review → 复审标记（feedback_reviewed 事件，同为 audit 遥测，无 KV 写）。
            if _arg(data, "op", 16) == "review":
                status = _arg(data, "status", 16)
                if status not in _REVIEW_STATUS:
                    raise admin.ArgValidationException("status must be reviewed|ignored|reset")
                case_key = _arg(data, "case_key", 200)
                if not case_key:
                    raise admin.ArgValidationException("case_key required")
                audit_record("feedback_reviewed", getattr(self, "userName", None),
                             case_key=case_key, status=status)
                confInfo["result"].append("ok", "true")
                return
            rating = (data.get("rating", [None]) or [None])[0]
            if rating not in _RATINGS:
                raise admin.ArgValidationException("rating must be 'up' or 'down'")
            audit_record(
                "feedback",
                getattr(self, "userName", None),
                capability=_arg(data, "capability", 64) or None,
                rating=rating,
                thread_id=_arg(data, "thread_id", 64) or None,
                detail=_arg(data, "detail", 500) or None,
            )
            confInfo["result"].append("ok", "true")
        except admin.ArgValidationException:
            raise
        except Exception as e:
            logger.exception("feedback record failed")
            raise admin.InternalException(str(e))


if __name__ == "__main__":
    admin.init(CopilotFeedbackHandler, admin.CONTEXT_NONE)
