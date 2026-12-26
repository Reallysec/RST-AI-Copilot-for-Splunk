# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Generation-progress poll handler — read-only.
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_progress.

GET ?id=<request_id> -> the real server-side phases reached so far by the
matching in-flight generate request (see copilot_progress). No writes, no
license gate, no capability requirement — it only reads an ephemeral,
per-request phase log the caller itself seeded via its own request_id."""

import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base

import copilot_progress

logger = logging.getLogger(__name__)


class CopilotProgressHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        self.supportedArgs.addOptArg("id")

    def handleList(self, confInfo):
        rid = (self.callerArgs.data.get("id", [None]) or [None])[0]
        # Opportunistic GC: a generate that was killed before its finally block
        # leaves a file that never gets a done marker. Cheap listdir on every
        # poll self-cleans them, so no dedicated tick job is needed.
        try:
            copilot_progress.sweep()
        except Exception:
            pass
        try:
            r = copilot_progress.read(rid)
        except Exception:
            logger.exception("copilot_progress read error")
            r = {"events": [], "done": False}
        confInfo["result"].append("events", json.dumps(r.get("events", []), ensure_ascii=False))
        confInfo["result"].append("done", "true" if r.get("done") else "false")


if __name__ == "__main__":
    admin.init(CopilotProgressHandler, admin.CONTEXT_NONE)
