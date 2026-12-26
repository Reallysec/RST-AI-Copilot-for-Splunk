# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""MCP 接入 — 状态 / 令牌 / 开关。/servicesNS/-/rst_splunk_ai_copilot/admin/copilot_mcp

GET                       -> status: enabled, bind, port, url, input_enabled,
                             alive (GET /health), tokens[public], calls_total
POST op=issue_token token_name= role=     -> token (plaintext, shown once) + tokens
POST op=revoke_token id=            -> tokens
POST op=save enabled= [port=] [bind=] -> status; flips [mcp] in local/copilot.conf
                                       AND the scripted input (enable = start now)

全部 admin：令牌等于一把能读索引的钥匙，签发 / 吊销 / 看有哪些都只给管理员。
"""
from __future__ import annotations

import json
import logging
import os
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import splunk.admin as admin
import splunk.entity as entity
import splunk.rest as rest

import copilot_base
import copilot_mcp_tools as core
from copilot_api_errors import ApiError
from copilot_audit import record as audit_record
from copilot_kvstore import KVStore
from copilot_syskey import system_key

logger = logging.getLogger(__name__)
APP = copilot_base.APP_NAME
# The inputs.conf stanza is `script://./bin/copilot_mcp_server.py`; splunkd's
# REST id for it is the `./bin/...` part URL-encoded TWICE (`.%252Fbin%252F...`)
# — the expanded /opt/... name the listing shows is display only and 404s.
SCRIPT = "./bin/copilot_mcp_server.py"
DEFAULTS = {"enabled": "0", "bind": "127.0.0.1", "port": "18100"}


def _input_path():
    return "/servicesNS/nobody/%s/data/inputs/script/%s" % (
        APP, urllib.parse.quote(urllib.parse.quote(SCRIPT, safe=""), safe=""))




def _wants_on(v) -> bool:
    return str(v).lower() in ("1", "true", "yes", "on")

class CopilotMcpHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for a in ("op", "token_name", "role", "id", "enabled", "port", "bind",
                  "search_account", "search_token"):
            self.supportedArgs.addOptArg(a)

    def _arg(self, key, default=None):
        vals = self.callerArgs.data.get(key) if self.callerArgs and self.callerArgs.data else None
        v = vals[0] if vals else None
        return v.strip() if isinstance(v, str) and v.strip() else default

    def _raw(self, key):
        """The argument's value as sent (stripped), or None when the key was not
        sent at all. Unlike _arg, an empty string stays an empty string, so a
        caller can CLEAR a stored value (token / account) by sending it blank."""
        data = self.callerArgs.data if self.callerArgs else None
        if not data or key not in data:
            return None
        vals = data.get(key)
        v = vals[0] if vals else ""
        return v.strip() if isinstance(v, str) else ""

    # ---------------------------------------------------------------- state --
    def _conf(self, sk) -> dict:
        try:
            ent = entity.getEntity("configs/conf-copilot", "mcp", namespace=APP, owner="nobody", sessionKey=sk)
            return {**DEFAULTS, **{k: v for k, v in dict(ent).items() if not k.startswith("eai:")}}
        except Exception:  # noqa: BLE001 — stanza absent → defaults
            return dict(DEFAULTS)

    def _input_enabled(self, sk) -> bool | None:
        try:
            _r, body = rest.simpleRequest(_input_path() + "?output_mode=json", sessionKey=sk,
                                          method="GET", raiseAllErrors=True)
            c = json.loads(body)["entry"][0]["content"]
            return not bool(c.get("disabled"))
        except Exception as e:  # noqa: BLE001
            logger.warning("mcp input lookup failed: %s", e)
            return None

    @staticmethod
    def _alive(bind: str, port: str) -> bool:
        try:
            with urllib.request.urlopen(f"http://{bind}:{port}/health", timeout=1.5) as r:
                return r.status == 200
        except Exception:  # noqa: BLE001
            return False

    def _status(self, sk) -> dict:
        c = self._conf(sk)
        kv = KVStore(sk)
        toks = [core.public_token(d) for d in core.list_tokens(kv)]
        toks.sort(key=lambda t: t.get("created_at") or 0, reverse=True)
        return {
            "enabled": str(c.get("enabled", "0")).lower() in ("1", "true", "yes"),
            "bind": c.get("bind"), "port": int(c.get("port") or 18100),
            "url": f"http://{c.get('bind')}:{c.get('port')}/mcp",
            "input_enabled": self._input_enabled(sk),
            "alive": self._alive(c.get("bind"), c.get("port")),
            "tokens": toks,
            "calls_total": sum(int(t.get("calls") or 0) for t in toks),
            # Low-privilege data-plane account. Report the name and whether a
            # token is stored; never the token itself. Without it the index
            # tools (run_spl / list_indexes / …) are disabled.
            "search_account": c.get("search_account") or "",
            "search_configured": bool(self._search_token(sk)),
        }

    def _search_token(self, sk) -> str:
        from copilot_secrets import get_secret
        try:
            return (get_secret(sk, "mcp_search_token") or "").strip()
        except Exception:  # noqa: BLE001
            return ""

    def _emit(self, confInfo, status: dict, **extra):
        # confInfo values must be strings (ints / None break the XML writer).
        for k, v in {**status, **extra}.items():
            confInfo["result"].append(k, json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list, bool)) or v is None else str(v))

    # ---------------------------------------------------------------- REST ---
    def handleList(self, confInfo):
        try:
            self._require_capability(copilot_base.CAP_ADMIN)
            self._emit(confInfo, self._status(self.getSessionKey()))
        except admin.AdminManagerException:
            raise
        except Exception:
            logger.exception("copilot_mcp status error")
            raise ApiError("internal_error_logged")

    def handleCreate(self, confInfo):
        try:
            self._require_capability(copilot_base.CAP_ADMIN)
            op = self._arg("op", "")
            # Revoking a token and turning the server off stay available on any
            # tier: an entitlement that lapsed must not strand a live bearer token
            # or a running server you cannot withdraw. Only issuing a token and
            # saving with the server on need the entitlement.
            if op == "issue_token" or (op == "save" and _wants_on(self._arg("enabled", "0"))):
                self._require_feature('mcp_server')
            sk = self.getSessionKey()
            kv = KVStore(sk)
            if op == "issue_token":
                role = self._arg("role", "viewer")
                try:
                    plain, doc = core.mint_token(self._arg("token_name", ""), role,
                                                 getattr(self, "userName", None) or "unknown", self._capabilities())
                except ValueError as e:
                    raise ApiError("forbidden", capability=str(e))
                core.save_token(kv, doc)
                audit_record("mcp_token_issue", doc["issuer"], token_id=doc["id"], token_name=doc["name"],
                             role=doc["role"])
                self._emit(confInfo, self._status(sk), token=plain, token_id=doc["id"])
            elif op == "revoke_token":
                tid = self._arg("id", "")
                if not tid or not core.revoke_token(kv, tid):
                    raise admin.ArgValidationException("unknown token id")
                audit_record("mcp_token_revoke", getattr(self, "userName", None), token_id=tid)
                self._emit(confInfo, self._status(sk))
            elif op == "save":
                self._save(sk)
                self._emit(confInfo, self._status(sk))
            else:
                raise admin.ArgValidationException(f"unknown op: {op}")
        except (admin.ArgValidationException, admin.AdminManagerException):
            raise
        except Exception:
            logger.exception("copilot_mcp %s error", self._arg("op"))
            raise ApiError("internal_error_logged")

    def _save(self, sk):
        enabled = _wants_on(self._arg("enabled", "0"))
        port = self._arg("port")
        bind = self._arg("bind")
        if port is not None and not (port.isdigit() and 1024 <= int(port) <= 65535):
            raise admin.ArgValidationException("port must be 1024-65535")
        if bind is not None and bind not in ("127.0.0.1", "0.0.0.0", "localhost", "::1"):
            # ponytail: only loopback/any; a hostname or interface IP means the
            # operator should front it with a proxy anyway.
            raise admin.ArgValidationException("bind must be 127.0.0.1 / 0.0.0.0 / ::1")
        ent = entity.getEntity("configs/conf-copilot", "mcp", namespace=APP, owner="nobody", sessionKey=sk)
        ent["enabled"] = "1" if enabled else "0"
        if port:
            ent["port"] = port
        if bind:
            ent["bind"] = bind
        account = self._raw("search_account")
        if account is not None:
            ent["search_account"] = account
        entity.setEntity(ent, sessionKey=system_key(sk))
        # Low-privilege data-plane account token. Empty string clears it; a
        # value stores it; absent arg leaves it unchanged. Stored in
        # storage/passwords, never in conf.
        token = self._raw("search_token")
        if token is not None:
            from copilot_secrets import delete_secret, store_secret
            if token:
                store_secret(sk, "mcp_search_token", token)
            else:
                delete_secret(sk, "mcp_search_token")
        # Flip the scripted input: enable starts the server now, disable stops
        # it. Always disable first so a port/bind change restarts a running one.
        try:
            rest.simpleRequest(_input_path() + "/disable", sessionKey=system_key(sk), method="POST", raiseAllErrors=True)
            if enabled:
                rest.simpleRequest(_input_path() + "/enable", sessionKey=system_key(sk), method="POST", raiseAllErrors=True)
        except Exception as e:  # noqa: BLE001
            logger.warning("mcp input toggle failed (server starts on next restart): %s", e)


if __name__ == "__main__":
    admin.init(CopilotMcpHandler, admin.CONTEXT_NONE)
