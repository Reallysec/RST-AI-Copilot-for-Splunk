# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Settings REST handler — read/write LLM config + secure api_key, and a
test-connection probe. Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_settings.

Edit is capability-gated (copilot_admin) via restmap.conf."""

import json
import logging
import os
import sys
import time
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base

from copilot_config import (
    CONF_FIELDS,
    load_llm_config,
    make_client,
    read_settings,
    require_saved_base_url,
    save_llm_conf,
    save_masking_conf,
    store_api_key,
    validate_llm_config,
)
from copilot_audit import record as audit_record
from copilot_coded import CodedValueError
from copilot_llm import LLMError
from copilot_masking import VALID_MODES

logger = logging.getLogger(__name__)

# Sent by the UI in the password field when the user did not retype the key —
# means "keep the stored one", so we must not overwrite with this sentinel.
KEEP_SENTINEL = "__keep__"

# Extra failover-provider args accepted on POST (op=provider_*). CONF_FIELDS
# already covers base_url/model/timeout_seconds; these are the provider-only ones.
_PROVIDER_ARGS = ("id", "priority", "enabled", "dims")
# [embeddings] args beyond CONF_FIELDS / _PROVIDER_ARGS (op=embeddings_save).
_EMBEDDING_ARGS = ("max_input_chars",)


class CopilotSettingsHandler(copilot_base.CopilotBaseHandler):
    WRITE_CAP = copilot_base.CAP_ADMIN  # provider / key / masking / system settings

    def setup(self):
        for arg in ("op", "api_key", "masking_mode", "section", "settings", *CONF_FIELDS, *_PROVIDER_ARGS, *_EMBEDDING_ARGS):
            self.supportedArgs.addOptArg(arg)

    def handleList(self, confInfo):
        # ?section=system -> the 系统设置 page's flat key/value view (copilot_system_settings);
        # default = the LLM / provider / embeddings view for AI 配置.
        if (self.callerArgs.data.get("section", [""]) or [""])[0] == "system":
            # Audit forwarding / threat-intel endpoints and the data allow-list:
            # admin-only to read, like they are to write. READ_CAP (copilot_use)
            # let any analyst or viewer read them through the 对外通道 page.
            self._require_capability(copilot_base.CAP_ADMIN)
            self._handle_system(confInfo, None)
            return
        try:
            settings = read_settings(self.getSessionKey())
            for k, v in settings.items():
                confInfo["result"].append(k, v)
            # Surface which LLM engine will actually run (agentic vs requests
            # fallback) and, when fallback, exactly why — so admins can tell a
            # hollow package / wrong Python apart from a working install.
            try:
                import copilot_bootstrap
                st = copilot_bootstrap.agentic_status()
                confInfo["result"].append("engine", "agentic" if st["available"] else "requests")
                confInfo["result"].append("engine_available", "true" if st["available"] else "false")
                confInfo["result"].append("engine_reason", st.get("reason", ""))
                confInfo["result"].append("engine_detail", st.get("detail", ""))
                confInfo["result"].append("engine_python", st.get("python", ""))
            except Exception as e:
                logger.warning("agentic status probe failed (non-fatal): %s", e)
            # Failover providers ([llm_provider:*] stanzas) + their health, for
            # the Settings page. Non-fatal — the primary card must render regardless.
            try:
                confInfo["result"].append("providers", json.dumps(self._providers_json()))
            except Exception as e:
                logger.warning("provider list failed (non-fatal): %s", e)
            # Embedding (semantic KB) config — non-secret, prefixed to avoid
            # clashing with the LLM base_url/model keys.
            try:
                import copilot_embeddings as emb
                for k, v in emb.read_settings(self.getSessionKey()).items():
                    confInfo["result"].append(f"embeddings_{k}", v)
            except Exception as e:
                logger.warning("embeddings settings failed (non-fatal): %s", e)
        except admin.AdminManagerException:
            raise
        except Exception as e:
            logger.exception("copilot_settings list error")
            raise admin.AdminManagerException(f"internal_error: {e}")

    def _providers_json(self):
        from copilot_providers import list_providers
        from copilot_kvstore import KVStore
        sk = self.getSessionKey()
        return list_providers(sk, KVStore(sk))

    def handleCreate(self, confInfo):
        op = (self.callerArgs.data.get("op", ["save"]) or ["save"])[0] or "save"
        if op == "test":
            self._handle_test(confInfo)
        elif op == "provider_save":
            self._handle_provider_save(confInfo)
        elif op == "provider_delete":
            self._handle_provider_delete(confInfo)
        elif op == "provider_test":
            self._handle_provider_test(confInfo)
        elif op == "embeddings_save":
            self._handle_embeddings_save(confInfo)
        elif op == "embeddings_test":
            self._handle_embeddings_test(confInfo)
        elif op == "system_save":
            self._handle_system(confInfo, self._arg("settings") or "{}")
        else:
            self._handle_save(confInfo)

    def _handle_system(self, confInfo, settings_json):
        """系统设置：settings_json=None -> read; else write the diff then read."""
        import copilot_system_settings as sysconf
        sk = self.getSessionKey()
        try:
            if settings_json is None:
                out = sysconf.read(sk)
            else:
                diff = json.loads(settings_json)
                if not isinstance(diff, dict):
                    raise admin.ArgValidationException("settings must be a JSON object")
                if any(str(diff.get(k) or "").strip() for k in ("audit.syslog_url", "audit.webhook_url")):
                    # Enterprise gate: setting a forwarding target needs the
                    # entitlement; clearing one never does.
                    from copilot_gate import GateContext
                    GateContext(sk, getattr(self, "userName", None))._require_feature("audit_forwarding")

                def audit(clean):
                    # Before the write, so the sinks being switched off still get
                    # it. Key names only: a value may hold a credential.
                    audit_record("settings_system_save", getattr(self, "userName", None), changed=sorted(clean),
                                 forwarding_cleared=[k for k in ("audit.syslog_url", "audit.webhook_url")
                                                     if clean.get(k) == ""] or None)
                out = sysconf.save(sk, diff, before_write=audit)
                confInfo["result"].append("saved", "true")
            for k, v in out.items():
                confInfo["result"].append(k, v)
        except ValueError as e:  # validation (also json decode) -> user error
            raise admin.ArgValidationException(str(e))
        except admin.AdminManagerException:
            raise
        except Exception as e:
            logger.exception("copilot_settings system error")
            raise admin.AdminManagerException(f"internal_error: {e}")

    def _handle_embeddings_save(self, confInfo):
        import copilot_embeddings as emb
        cap = self._arg("max_input_chars")
        if cap is None and "max_input_chars" in self.callerArgs.data:
            cap = ""  # a blank form field arrives as None; "" = reset to the default
        sk = self.getSessionKey()
        try:
            emb.save_config(sk, {
                "enabled": self._arg("enabled"),
                "base_url": self._arg("base_url"),
                "model": self._arg("model"),
                "api_key": self._arg("api_key"),
                "dims": self._arg("dims"),
                "max_input_chars": cap,
            })
            self._audit("settings_embeddings_save", base_url=self._arg("base_url"),
                        key_changed=self._arg("api_key") not in (None, "", KEEP_SENTINEL))
            for k, v in emb.read_settings(sk).items():
                confInfo["result"].append(f"embeddings_{k}", v)
            confInfo["result"].append("saved", "true")
        except CodedValueError as e:
            raise admin.ArgValidationException(str(e)) from e
        except admin.AdminManagerException:
            raise
        except Exception as e:
            logger.exception("embeddings_save error")
            raise admin.AdminManagerException(f"internal_error: {e}")

    def _handle_embeddings_test(self, confInfo):
        import copilot_embeddings as emb
        sk = self.getSessionKey()
        try:
            r = emb.test(sk, {
                "base_url": self._arg("base_url"),
                "model": self._arg("model"),
                "api_key": self._arg("api_key"),
            }, user=getattr(self, "userName", None))
            confInfo["result"].append("ok", "true" if r.get("ok") else "false")
            if r.get("ok"):
                confInfo["result"].append("dim", str(r.get("dim", "")))
            else:
                confInfo["result"].append("error", r.get("error", ""))
                confInfo["result"].append("error_code", r.get("error_code", ""))
        except CodedValueError as e:
            raise admin.ArgValidationException(str(e)) from e
        except Exception as e:
            logger.exception("embeddings_test error")
            confInfo["result"].append("ok", "false")
            confInfo["result"].append("error", f"internal_error: {e}")

    def _arg(self, key):
        return (self.callerArgs.data.get(key, [None]) or [None])[0]

    def _audit(self, op, base_url=None, **fields):
        """One audit line per saved change; the host only, a URL may hold a credential."""
        try:
            host = urlparse(base_url or "").hostname
        except ValueError:
            host = None
        audit_record(op, getattr(self, "userName", None), host=host, **fields)

    def _handle_provider_save(self, confInfo):
        from copilot_providers import save_provider, _truthy
        sk = self.getSessionKey()
        if _truthy(self._arg("enabled"), True):
            # Enterprise gate: an enabled extra provider IS failover. Saving it
            # disabled (or deleting it) stays open so a downgrade can tidy up.
            from copilot_gate import GateContext
            GateContext(sk, getattr(self, "userName", None))._require_feature("llm_failover")
        try:
            pid = save_provider(sk, {
                "id": self._arg("id"),
                "base_url": self._arg("base_url"),
                "model": self._arg("model"),
                "timeout_seconds": self._arg("timeout_seconds"),
                "priority": self._arg("priority"),
                "enabled": self._arg("enabled"),
                "api_key": self._arg("api_key"),
                "reasoning": self._arg("reasoning"),
            })
            self._audit("settings_provider_save", base_url=self._arg("base_url"), provider_id=pid,
                        enabled=_truthy(self._arg("enabled"), True),
                        key_changed=self._arg("api_key") not in (None, "", KEEP_SENTINEL))
            confInfo["result"].append("saved", "true")
            confInfo["result"].append("id", pid)
            confInfo["result"].append("providers", json.dumps(self._providers_json()))
        except ValueError as e:
            raise admin.ArgValidationException(str(e))
        except admin.AdminManagerException:
            raise
        except Exception as e:
            logger.exception("provider_save error")
            raise admin.AdminManagerException(f"internal_error: {e}")

    def _handle_provider_delete(self, confInfo):
        from copilot_providers import delete_provider
        from copilot_kvstore import KVStore
        sk = self.getSessionKey()
        try:
            delete_provider(sk, self._arg("id"), KVStore(sk))
            self._audit("settings_provider_delete", provider_id=self._arg("id"))
            confInfo["result"].append("deleted", "true")
            confInfo["result"].append("providers", json.dumps(self._providers_json()))
        except ValueError as e:
            raise admin.ArgValidationException(str(e))
        except Exception as e:
            logger.exception("provider_delete error")
            raise admin.AdminManagerException(f"internal_error: {e}")

    def _handle_provider_test(self, confInfo):
        from copilot_providers import test_provider
        sk = self.getSessionKey()
        try:
            r = test_provider(sk, {
                "id": self._arg("id"),
                "base_url": self._arg("base_url"),
                "model": self._arg("model"),
                "api_key": self._arg("api_key"),
            })
            confInfo["result"].append("ok", "true" if r.get("ok") else "false")
            if r.get("ok"):
                confInfo["result"].append("latency_ms", str(r.get("latency_ms", "")))
                confInfo["result"].append("model", r.get("model", ""))
            else:
                confInfo["result"].append("error", r.get("error", ""))
        except CodedValueError as e:
            raise admin.ArgValidationException(str(e)) from e
        except Exception as e:
            logger.exception("provider_test error")
            confInfo["result"].append("ok", "false")
            confInfo["result"].append("error", f"internal_error: {e}")

    def _collect_conf_fields(self) -> dict:
        out = {}
        for k in CONF_FIELDS:
            v = (self.callerArgs.data.get(k, [None]) or [None])[0]
            if v is not None and v != "":
                out[k] = v
        return out

    def _handle_save(self, confInfo):
        session_key = self.getSessionKey()
        changed = []
        try:
            conf_fields = self._collect_conf_fields()
            new_key = (self.callerArgs.data.get("api_key", [None]) or [None])[0]
            if "base_url" in conf_fields and (not new_key or new_key == KEEP_SENTINEL):
                cur = load_llm_config(session_key, validate=False)
                if cur.get("api_key"):  # a stored key would follow the new URL
                    require_saved_base_url(conf_fields["base_url"], cur.get("base_url"))
            if conf_fields:
                save_llm_conf(session_key, conf_fields)
                changed += sorted(conf_fields)

            masking_mode = (self.callerArgs.data.get("masking_mode", [None]) or [None])[0]
            if masking_mode:
                if masking_mode not in VALID_MODES:
                    raise admin.ArgValidationException(f"invalid masking_mode: {masking_mode}")
                save_masking_conf(session_key, masking_mode)
                changed.append(f"masking_mode={masking_mode}")

            api_key = (self.callerArgs.data.get("api_key", [None]) or [None])[0]
            if api_key and api_key != KEEP_SENTINEL:
                store_api_key(session_key, api_key)
                changed.append("api_key")

            settings = read_settings(session_key)
            for k, v in settings.items():
                confInfo["result"].append(k, v)
            confInfo["result"].append("saved", "true")
        except CodedValueError as e:
            raise admin.ArgValidationException(str(e)) from e
        except admin.AdminManagerException:
            raise
        except Exception as e:
            logger.exception("copilot_settings save error")
            raise admin.AdminManagerException(f"internal_error: {e}")
        finally:  # what was written is recorded even when a later step failed
            if changed:
                self._audit("settings_llm_save", base_url=conf_fields.get("base_url"), changed=changed)

    def _handle_test(self, confInfo):
        session_key = self.getSessionKey()
        try:
            # Use saved config as the base, but let any just-submitted fields
            # override it so admins can validate before saving.
            cfg = load_llm_config(session_key, validate=False)
            saved_base_url = cfg.get("base_url")
            for k in CONF_FIELDS:
                v = (self.callerArgs.data.get(k, [None]) or [None])[0]
                if v:
                    cfg[k] = v
            submitted_key = (self.callerArgs.data.get("api_key", [None]) or [None])[0]
            if submitted_key and submitted_key != KEEP_SENTINEL:
                cfg["api_key"] = submitted_key
            else:
                require_saved_base_url(cfg.get("base_url"), saved_base_url)
            validate_llm_config(cfg)

            client = make_client(cfg, timeout_seconds=30)
            t0 = time.time()
            try:
                client.ping()
            except LLMError as e:
                confInfo["result"].append("ok", "false")
                confInfo["result"].append("error", str(e))
                return
            confInfo["result"].append("ok", "true")
            confInfo["result"].append("latency_ms", str(int((time.time() - t0) * 1000)))
            confInfo["result"].append("model", cfg.get("model") or "")
        except CodedValueError as e:  # stored key + foreign URL -> 400, coded
            raise admin.ArgValidationException(str(e)) from e
        except admin.AdminManagerException as e:
            confInfo["result"].append("ok", "false")
            confInfo["result"].append("error", str(e))
        except Exception as e:
            logger.exception("copilot_settings test error")
            confInfo["result"].append("ok", "false")
            confInfo["result"].append("error", f"internal_error: {e}")


if __name__ == "__main__":
    admin.init(CopilotSettingsHandler, admin.CONTEXT_NONE)
