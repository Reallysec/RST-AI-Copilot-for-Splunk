# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""LLM token 用量面板端点（只读）。

Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_usage.
GET op=overview（默认）→ 月初至今 token 聚合 + 可选成本 + 月度预算态。

只读（几个 stats 搜索 over sourcetype=copilot:audit），无 KV 写 → 无 capability.write；
应用 RBAC 治理访问。预算告警由 copilot_usage.tick_budget 经 copilot_tick 驱动（越界经现有
notify 渠道派一次）。
"""

import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base
from copilot_api_errors import ApiError

import copilot_usage

logger = logging.getLogger(__name__)


class CopilotUsageHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        self.supportedArgs.addOptArg("op")

    def _arg(self, key, default=None):
        vals = self.callerArgs.data.get(key) if self.callerArgs and self.callerArgs.data else None
        return (vals[0] if vals else default) if vals is not None else default

    def handleList(self, confInfo):
        try:
            sk = self.getSessionKey()
            op = self._arg("op", "overview")
            if op == "overview":
                confInfo["result"].append("overview",
                                          json.dumps(copilot_usage.overview(sk), ensure_ascii=False))
            else:
                raise admin.ArgValidationException(f"unknown op: {op}")
        except admin.ArgValidationException:
            raise
        except Exception:
            logger.exception("copilot_usage list error")
            raise ApiError("internal_error_logged")


if __name__ == "__main__":
    admin.init(CopilotUsageHandler, admin.CONTEXT_NONE)
