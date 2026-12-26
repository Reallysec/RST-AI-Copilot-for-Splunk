# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""SPL preview REST handler — runs a generated read-only SPL and returns a
capped sample (real values, see copilot_preview) so the UI can show results inline.
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_preview."""

import json
import logging
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base
from copilot_api_errors import ApiError
import copilot_preview
from copilot_audit import record as audit_record

logger = logging.getLogger(__name__)

MAX_SPL_LEN = 8000
MAX_COUNT = 1000


def _int_arg(data, key, default, lo, hi):
    raw = (data.get(key, [None]) or [None])[0]
    try:
        return max(lo, min(hi, int(raw)))
    except (TypeError, ValueError):
        return default


class CopilotPreviewHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for arg in ("spl", "masking_mode", "count", "earliest", "latest"):
            self.supportedArgs.addOptArg(arg)

    def handleList(self, confInfo):
        confInfo["result"].append("status", "ready")
        confInfo["result"].append("endpoint", "POST spl=<read-only SPL>")

    def handleCreate(self, confInfo):
        try:
            spl = (self.callerArgs.data.get("spl", [None]) or [None])[0]
            if not spl or not spl.strip():
                raise admin.ArgValidationException("spl is required")
            if len(spl) > MAX_SPL_LEN:
                raise admin.ArgValidationException(f"spl exceeds {MAX_SPL_LEN} chars")

            sk = self.getSessionKey()

            # 对话面把 `| head N` 的 N 交给这里：默认仍是 5 行的「预览」，最多 1000。
            count = _int_arg(self.callerArgs.data, "count", copilot_preview.PREVIEW_CAP, 1, MAX_COUNT)
            earliest = (self.callerArgs.data.get("earliest", [None]) or [None])[0]
            latest = (self.callerArgs.data.get("latest", [None]) or [None])[0]

            t0 = time.time()
            result = copilot_preview.run_preview(sk, spl.strip(), cap=count,
                                                 earliest=earliest or None, latest=latest or None)
            latency = int((time.time() - t0) * 1000)

            confInfo["result"].append("ok", "true" if result.get("ok") else "false")
            if result.get("ok"):
                confInfo["result"].append("row_count", str(result.get("row_count", 0)))
                confInfo["result"].append("capped", "true" if result.get("capped") else "false")
                confInfo["result"].append("rows", json.dumps(result.get("rows", []), ensure_ascii=False))
            else:
                confInfo["result"].append("error", str(result.get("error", ""))[:400])

            audit_record("preview", getattr(self, "userName", None),
                         latency_ms=latency, refused=not result.get("ok"),
                         row_count=result.get("row_count"))

        except admin.ArgValidationException:
            raise
        except admin.AdminManagerException:
            raise
        except Exception:
            logger.exception("copilot_preview error")
            raise ApiError("internal_error_logged")


if __name__ == "__main__":
    admin.init(CopilotPreviewHandler, admin.CONTEXT_NONE)
