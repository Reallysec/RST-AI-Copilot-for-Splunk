# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""首页引导清单 + 一键演示数据。
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_onboarding.

GET                     五步的事实（copilot_onboarding.status）+ 演示数据状态
POST op=seed_demo       灌 rst_copilot_demo（copilot_admin）
POST op=remove_demo     拆掉演示数据（copilot_admin）
"""
import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base
import copilot_demo_seed
import copilot_onboarding
from copilot_api_errors import ApiError
from copilot_audit import record as audit_record

logger = logging.getLogger(__name__)


class CopilotOnboardingHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        self.supportedArgs.addOptArg("op")

    def _user(self):
        return getattr(self, "userName", None) or "nobody"

    def _apply_conf(self):
        # ponytail: module-level index name; functions read it at call time.
        try:
            from splunk.clilib import cli_common
            idx = str((cli_common.getConfStanza("copilot", "onboarding") or {}).get("demo_index") or "").strip()
            if idx:
                copilot_demo_seed.DEMO_INDEX = idx
        except Exception:  # noqa: BLE001
            pass

    def handleList(self, confInfo):
        sk = self.getSessionKey()
        self._apply_conf()
        st = copilot_onboarding.status(self, sk, self._user())
        for k, v in st.items():
            confInfo["result"].append(k, "" if v is None else (json.dumps(v) if isinstance(v, bool) else str(v)))
        try:
            confInfo["result"].append("demo", json.dumps(copilot_demo_seed.status(sk)))
        except Exception as e:  # noqa: BLE001
            confInfo["result"].append("demo", json.dumps({"exists": False, "error": str(e)[:120]}))

    def handleCreate(self, confInfo):
        op = (self.callerArgs.data.get("op", [None]) or [None])[0] or ""
        self._gate_op(op, admin=("seed_demo", "remove_demo"))
        sk = self.getSessionKey()
        self._apply_conf()
        try:
            if op == "seed_demo":
                out = copilot_demo_seed.run(sk)
            elif op == "remove_demo":
                out = copilot_demo_seed.remove(sk)
            else:
                raise admin.ArgValidationException(f"unknown op '{op}'")
        except (admin.ArgValidationException, admin.AdminManagerException):
            raise
        except Exception as e:
            logger.exception("copilot_onboarding %s failed", op)
            raise ApiError("internal_error", reason=str(e)[:200])
        audit_record(op, self._user(), **{k: v for k, v in out.items() if not isinstance(v, list)})
        confInfo["result"].append("ok", "true")
        confInfo["result"].append("result", json.dumps(out))


if __name__ == "__main__":
    admin.init(CopilotOnboardingHandler, admin.CONTEXT_NONE)
