# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Query favorites REST handler — list / add / delete the current user's saved
NL queries (the personal template library).
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_favorites.

Personal, user-scoped data (isolation by user field + query scope), so — like
copilot_conversations — writes need NO capability.write; app RBAC governs access.
"""

import json
import logging
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base
from copilot_api_errors import ApiError

import copilot_favorites
from copilot_kvstore import KVStore

logger = logging.getLogger(__name__)


class CopilotFavoritesHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for arg in ("op", "id", "question", "spl", "label"):
            self.supportedArgs.addOptArg(arg)

    def _arg(self, key, default=None):
        vals = self.callerArgs.data.get(key) if self.callerArgs and self.callerArgs.data else None
        return (vals[0] if vals else default) if vals is not None else default

    def _user(self):
        return getattr(self, "userName", None) or "unknown"

    def handleList(self, confInfo):
        try:
            favs = copilot_favorites.list_favorites(KVStore(self.getSessionKey()), self._user())
            confInfo["result"].append("favorites", json.dumps(favs, ensure_ascii=False))
        except Exception:
            logger.exception("copilot_favorites list error")
            raise ApiError("internal_error_logged")

    def handleCreate(self, confInfo):
        try:
            op = self._arg("op", "add")
            user = self._user()
            kv = KVStore(self.getSessionKey())
            if op == "add":
                rec = copilot_favorites.add_favorite(
                    kv, user,
                    question=self._arg("question", ""),
                    spl=self._arg("spl", ""),
                    label=self._arg("label", ""),
                    ts=time.time(),
                )
                confInfo["result"].append("favorite", json.dumps(rec, ensure_ascii=False))
            elif op == "delete":
                ok = copilot_favorites.delete_favorite(kv, user, self._arg("id"))
                confInfo["result"].append("deleted", "true" if ok else "false")
            else:
                raise admin.ArgValidationException(f"unknown op: {op}")
        except ValueError as e:
            raise admin.ArgValidationException(str(e))
        except admin.ArgValidationException:
            raise
        except Exception:
            logger.exception("copilot_favorites error")
            raise ApiError("internal_error_logged")


if __name__ == "__main__":
    admin.init(CopilotFavoritesHandler, admin.CONTEXT_NONE)
