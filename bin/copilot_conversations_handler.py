# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Conversations REST handler — list the current user's NL→SPL threads, fetch
one thread's turns for replay, or delete a thread.
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_conversations."""

import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base
from copilot_api_errors import ApiError

import copilot_conversations

logger = logging.getLogger(__name__)


class CopilotConversationsHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for arg in ("op", "thread_id"):
            self.supportedArgs.addOptArg(arg)

    def handleList(self, confInfo):
        # GET → list this user's threads
        try:
            user = getattr(self, "userName", None) or "unknown"
            threads = copilot_conversations.list_threads(self.getSessionKey(), user)
            confInfo["result"].append("threads", json.dumps(threads, ensure_ascii=False))
        except Exception:
            logger.exception("copilot_conversations list error")
            raise ApiError("internal_error_logged")

    def handleCreate(self, confInfo):
        try:
            op = (self.callerArgs.data.get("op", ["get"]) or ["get"])[0] or "get"
            thread_id = (self.callerArgs.data.get("thread_id", [None]) or [None])[0]
            user = getattr(self, "userName", None) or "unknown"
            sk = self.getSessionKey()

            if not thread_id:
                raise admin.ArgValidationException("thread_id is required")

            if op == "delete":
                ok = copilot_conversations.delete_thread(sk, thread_id, user)
                confInfo["result"].append("deleted", "true" if ok else "false")
            else:
                turns = copilot_conversations.get_thread(sk, thread_id, user)
                confInfo["result"].append("turns", json.dumps(turns, ensure_ascii=False))

        except admin.ArgValidationException:
            raise
        except admin.AdminManagerException:
            raise
        except Exception:
            logger.exception("copilot_conversations error")
            raise ApiError("internal_error_logged")


if __name__ == "__main__":
    admin.init(CopilotConversationsHandler, admin.CONTEXT_NONE)
