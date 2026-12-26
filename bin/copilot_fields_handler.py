# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Field dictionary handler — reads Splunk metadata (indexes / sourcetypes /
fields+samples). No LLM. Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_fields."""

import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base
from copilot_api_errors import ApiError

from copilot_schema import EARLIEST, SAMPLE_EVENTS, is_safe_name, list_fields, list_indexes, list_sourcetypes

logger = logging.getLogger(__name__)


class CopilotFieldsHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for arg in ("index", "sourcetype"):
            self.supportedArgs.addOptArg(arg)

    def handleList(self, confInfo):
        confInfo["result"].append("status", "ready")
        confInfo["result"].append("endpoint", "POST [index=..] [sourcetype=..]")

    def handleCreate(self, confInfo):
        try:
            index = (self.callerArgs.data.get("index", [None]) or [None])[0]
            sourcetype = (self.callerArgs.data.get("sourcetype", [None]) or [None])[0]
            index = index.strip() if index else ""
            sourcetype = sourcetype.strip() if sourcetype else ""

            if index and not is_safe_name(index):
                raise admin.ArgValidationException("invalid index name")
            if sourcetype and not is_safe_name(sourcetype):
                raise admin.ArgValidationException("invalid sourcetype name")

            sk = self.getSessionKey()
            u = getattr(self, "userName", None) or ""
            try:
                if not index:
                    mode, rows = "indexes", list_indexes(sk, user=u)
                elif not sourcetype:
                    mode, rows = "sourcetypes", list_sourcetypes(sk, index, user=u)
                else:
                    mode, rows = "fields", list_fields(sk, index, sourcetype, user=u)
            except Exception as e:
                raise admin.AdminManagerException(f"search_failed: {e}")

            confInfo["result"].append("mode", mode)
            confInfo["result"].append("rows", json.dumps(rows, ensure_ascii=False))
            if mode == "fields":
                # 字段字典页据此判断「只扫了前一批」：某字段 count 到顶 = 采样被截断。
                confInfo["result"].append("sample_limit", str(SAMPLE_EVENTS))
                confInfo["result"].append("earliest", EARLIEST)

        except admin.ArgValidationException:
            raise
        except admin.AdminManagerException:
            raise
        except Exception:
            logger.exception("copilot_fields error")
            raise ApiError("internal_error_logged")


if __name__ == "__main__":
    admin.init(CopilotFieldsHandler, admin.CONTEXT_NONE)
