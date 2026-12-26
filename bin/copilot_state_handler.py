# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Per-user key/value state — the Elastic edition's `/api/state/{kind}/{key}` on KV store.
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_state.

GET  op=list kind=          -> items[{key,value,updated_at,updated_by}]
GET  op=get  kind= key=     -> {key,value|null}
POST op=put  kind= key= value=<json>
POST op=delete kind= key=

Everything is scoped to the calling user (prefs, saved queries, triage
dispositions, conversation index…); the `_key` is user|kind|key so two users
never collide and a list is one KV query. Personal data → no capability.write,
same as copilot_favorites.

kind=eula rows are license terms acceptances (ee/license_terms.py, and the EULA
click-through up to 2.0.25): put and delete refuse that kind.
"""

import hashlib
import json
import logging
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base
import copilot_cmd_lang
from copilot_api_errors import ApiError

from copilot_kvstore import KVStore

logger = logging.getLogger(__name__)

COLLECTION = "copilot_state"
_MAX_VALUE = 256 * 1024  # a pref / saved-query blob; anything bigger is a bug upstream


def _doc_key(user: str, kind: str, key: str) -> str:
    # KV _key is limited to safe chars; hash the user-supplied parts.
    return hashlib.sha1(f"{user}\x00{kind}\x00{key}".encode("utf-8")).hexdigest()


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def state_list(kv, user: str, kind: str, scope: str | None = None) -> list:
    # `scope` narrows the list to the rows put with that scope (triage marks of
    # one run); without it the list is every row of the kind, capped at 500.
    query = {"user": user, "kind": kind, **({"scope": scope} if scope else {})}
    docs = kv.query(COLLECTION, query=query, limit=500)
    out = []
    for d in docs:
        try:
            value = json.loads(d.get("value") or "null")
        except ValueError:
            value = None
        out.append({
            "key": d.get("key"),
            "value": value,
            "updated_at": _iso(float(d.get("updated_at") or 0)) if d.get("updated_at") else None,
            "updated_by": d.get("user"),
        })
    return out


def state_get(kv, user: str, kind: str, key: str):
    doc = kv.get(COLLECTION, _doc_key(user, kind, key))
    if not doc:
        return None
    try:
        return json.loads(doc.get("value") or "null")
    except ValueError:
        return None


def _writable(kind: str) -> None:
    # Acceptance records and MCP token rows share the collection: no caller of these
    # helpers may forge, erase or crowd out one.
    if kind in ("eula", "mcp_tokens", "mcp_token_usage"):
        raise ApiError("state_kind_reserved", kind=kind)


def state_put(kv, user: str, kind: str, key: str, raw_value: str, scope: str | None = None) -> None:
    _writable(kind)
    if raw_value is None or len(raw_value) > _MAX_VALUE:
        raise ValueError("value 缺失或超过 256KB")
    json.loads(raw_value)  # must be JSON; store the canonical string
    kv.upsert(COLLECTION, _doc_key(user, kind, key), {
        "user": user, "kind": kind, "key": key,
        "value": raw_value, "updated_at": time.time(),
        **({"scope": scope} if scope else {}),
    })


def state_delete(kv, user: str, kind: str, key: str) -> None:
    _writable(kind)
    kv.delete(COLLECTION, _doc_key(user, kind, key))


def mirror_ui_lang(session_key: str, user: str, raw_value: str) -> None:
    # The search commands' error-language chain reads user-prefs while the KV
    # store is still starting. Never fails the pref save (already stored).
    try:
        lang = json.loads(raw_value).get("lang")
    except Exception:  # noqa: BLE001 — not a JSON object: no language in it
        return
    copilot_cmd_lang.sync_user_prefs(session_key, user, lang)


class CopilotStateHandler(copilot_base.CopilotBaseHandler):
    def setup(self):
        for arg in ("op", "kind", "key", "value", "scope"):
            self.supportedArgs.addOptArg(arg)

    def _arg(self, key, default=None):
        vals = self.callerArgs.data.get(key) if self.callerArgs and self.callerArgs.data else None
        return (vals[0] if vals else default) if vals is not None else default

    def _user(self):
        return getattr(self, "userName", None) or "unknown"

    def _kind_key(self, need_key=True):
        kind = (self._arg("kind") or "").strip()
        key = (self._arg("key") or "").strip()
        if not kind or (need_key and not key):
            raise admin.ArgValidationException("kind / key 不能为空")
        return kind, key

    def handleList(self, confInfo):
        try:
            op = self._arg("op", "list")
            kv = KVStore(self.getSessionKey())
            if op == "list":
                kind, _ = self._kind_key(need_key=False)
                confInfo["result"].append(
                    "items", json.dumps(state_list(kv, self._user(), kind, (self._arg("scope") or "").strip() or None),
                                        ensure_ascii=False))
            elif op == "get":
                kind, key = self._kind_key()
                confInfo["result"].append("key", key)
                confInfo["result"].append(
                    "value", json.dumps(state_get(kv, self._user(), kind, key), ensure_ascii=False))
            else:
                raise admin.ArgValidationException(f"unknown op: {op}")
        except (admin.ArgValidationException, ApiError):
            raise
        except Exception:
            logger.exception("copilot_state list error")
            raise ApiError("internal_error_logged")

    def handleCreate(self, confInfo):
        try:
            op = self._arg("op", "put")
            kv = KVStore(self.getSessionKey())
            kind, key = self._kind_key()
            if op == "put":
                value = self._arg("value")
                state_put(kv, self._user(), kind, key, value, (self._arg("scope") or "").strip() or None)
                if (kind, key) == ("pref", "ui"):
                    # The current-context user only (userName falls back to
                    # 'unknown'); no identity -> no write.
                    mirror_ui_lang(self.getSessionKey(), getattr(self, "_caller_user", ""), value)
                confInfo["result"].append("ok", "true")
            elif op == "delete":
                state_delete(kv, self._user(), kind, key)
                confInfo["result"].append("ok", "true")
            else:
                raise admin.ArgValidationException(f"unknown op: {op}")
        except ValueError as e:
            raise admin.ArgValidationException(str(e))
        except (admin.ArgValidationException, ApiError):
            raise
        except Exception:
            logger.exception("copilot_state error")
            raise ApiError("internal_error_logged")


if __name__ == "__main__":
    admin.init(CopilotStateHandler, admin.CONTEXT_NONE)
