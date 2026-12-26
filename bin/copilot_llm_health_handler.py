# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""LLM Provider 健康点阵端点（只读）。

Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_llm_health.
GET op=summary（默认）→ 主 Provider + 已启用故障转移 Provider 的持久化健康快照
（copilot_llm_health KV，含 down/down_until/last_ok/last_error）。

只读（KV 读 + 主 cfg 只读）→ 无 capability.write；应用 RBAC 治理访问。
健康数据由 copilot_providers.tick_probe（tick 主动探活）与 router 内联失败记录写入；
本端点仅回读，供顶栏全局点阵每页轮询。密钥永不外露。
"""

import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base
from copilot_api_errors import ApiError

import copilot_providers
from copilot_kvstore import KVStore

logger = logging.getLogger(__name__)


class CopilotLlmHealthHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        self.supportedArgs.addOptArg("op")

    def _arg(self, key, default=None):
        vals = self.callerArgs.data.get(key) if self.callerArgs and self.callerArgs.data else None
        return (vals[0] if vals else default) if vals is not None else default

    def handleList(self, confInfo):
        try:
            sk = self.getSessionKey()
            op = self._arg("op", "summary")
            if op == "summary":
                summary = copilot_providers.health_summary(sk, KVStore(sk))
                confInfo["result"].append("summary", json.dumps(summary, ensure_ascii=False))
            else:
                raise admin.ArgValidationException(f"unknown op: {op}")
        except admin.ArgValidationException:
            raise
        except Exception:
            logger.exception("copilot_llm_health list error")
            raise ApiError("internal_error_logged")


if __name__ == "__main__":
    admin.init(CopilotLlmHealthHandler, admin.CONTEXT_NONE)
