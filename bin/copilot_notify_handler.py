# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Notify (对外通道) handler — target/schedule/SMTP CRUD + delivery list/retry + test send.
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_notify.
Write-gated by capability.write=copilot_admin in restmap.conf."""

import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base

import copilot_notify
from copilot_api_errors import ApiError
import copilot_channels as channels
from copilot_tickets import TicketError
from ee_loader import load_ee
from copilot_kvstore import KVStore
from copilot_audit import record as audit_record

logger = logging.getLogger(__name__)


def create_ticket(handler, sk, kv, *, kind, title, markdown, severity, ref, links=None):
    """Open a ticket from any handler (notify / investigate / incident share this).
    `links` is JSON {label: url} or empty. Raises TicketError; audits on success."""
    # Every ticket, from whichever page, goes through here — one entitlement gate
    # for the whole ServiceNow / Jira surface. Without ee/ it raises feature_sealed.
    handler._require_feature('ticketing')
    tickets = load_ee("tickets", handler)
    if not (title or "").strip():
        raise admin.ArgValidationException("title is required")
    try:
        link_map = json.loads(links) if isinstance(links, str) and links.strip() else (links or {})
    except (TypeError, ValueError):
        link_map = {}
    tcfg, token = copilot_notify.tickets_context(kv, sk)
    user = getattr(handler, "userName", None) or "unknown"
    # ServiceNow / Jira are external like the notify channels: mask per [masking]
    # mode. No try/except — if masking fails the ticket is not opened (fail closed).
    from copilot_masking import mask_text
    from copilot_config import get_masking_mode
    mode = get_masking_mode(sk)
    title, markdown = mask_text(title, mode), mask_text(markdown or "", mode)
    doc = tickets.create_for(handler, kv, tcfg, token, kind=kind, title=title, description_md=markdown,
                             severity=severity or "medium", ref=ref or "", user=user, links=link_map)
    audit_record("ticket_create", user, provider=doc.get("provider"), key=doc.get("key"),
                 kind=kind, severity=doc.get("severity"), ref=ref or "")
    return doc


class CopilotNotifyHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for arg in ("op", "schedule", "target", "smtp", "id", "kind", "status", "limit",
                    "tickets", "ref", "title", "markdown", "severity", "links"):
            self.supportedArgs.addOptArg(arg)

    def handleList(self, confInfo):
        # GET -> redacted config (targets never expose secrets) + deliveries
        # (optional kind / status / limit filters, the Elastic edition /api/notify/deliveries).
        try:
            sk = self.getSessionKey()
            kv = KVStore(sk)
            a = lambda k: (self.callerArgs.data.get(k, [""]) or [""])[0]  # noqa: E731
            try:
                limit = int(a("limit") or 50)
            except ValueError:
                limit = 50
            confInfo["result"].append("config", json.dumps(copilot_notify.get_config(kv), ensure_ascii=False))
            confInfo["result"].append("deliveries", json.dumps(
                copilot_notify.list_deliveries(kv, kind=a("kind") or None, status=a("status") or None, limit=limit),
                ensure_ascii=False))
            if a("ref"):  # tickets already opened for this investigation / report
                import copilot_tickets
                confInfo["result"].append("tickets", json.dumps(copilot_tickets.list_for(kv, a("ref")), ensure_ascii=False))
        except Exception:
            logger.exception("copilot_notify status error")
            raise ApiError("internal_error_logged")

    def handleCreate(self, confInfo):
        try:
            op = (self.callerArgs.data.get("op", [""]) or [""])[0]
            self._gate_op(op, admin=("upsert_target", "delete_target", "save_smtp", "save_schedule",
                                     "save_tickets", "tickets_test"),
                          write=("test_send", "retry_delivery", "create_ticket"))
            sk = self.getSessionKey()
            kv = KVStore(sk)
            user = getattr(self, "userName", None) or "unknown"

            if op == "save_schedule":
                schedule = self._json_arg("schedule")
                # Report periods are Enterprise (scheduled_reports); the alert-push
                # threshold in the same form is free. The form resubmits the stored
                # periods, so only ADDING one needs the license (stored ones stay
                # inert without it: ee.report_scheduler skips them).
                if isinstance(schedule, dict):
                    stored = set((copilot_notify.get_config(kv).get("schedule") or {}).get("periods") or [])
                    if set(schedule.get("periods") or []) - stored:
                        self._require_feature('scheduled_reports')
                cfg = copilot_notify.save_schedule(kv, schedule)
                confInfo["result"].append("config", json.dumps(cfg, ensure_ascii=False))
            elif op == "upsert_target":
                target = self._json_arg("target")
                cfg = copilot_notify.upsert_target(kv, sk, target)
                audit_record("notify_target_upsert", user, name=target.get("name"))
                confInfo["result"].append("config", json.dumps(cfg, ensure_ascii=False))
            elif op == "delete_target":
                tid = (self.callerArgs.data.get("id", [""]) or [""])[0]
                if not tid:
                    raise admin.ArgValidationException("id is required")
                ok = copilot_notify.delete_target(kv, sk, tid)
                confInfo["result"].append("deleted", "true" if ok else "false")
            elif op == "test_send":
                tid = (self.callerArgs.data.get("id", [""]) or [""])[0]
                if not tid:
                    raise admin.ArgValidationException("id is required")
                self._test_send(sk, kv, tid)
                confInfo["result"].append("sent", "true")
                audit_record("notify_test_send", user, target_id=tid)
            elif op == "save_smtp":
                smtp = self._json_arg("smtp")
                cfg = copilot_notify.save_smtp(kv, sk, smtp)
                audit_record("notify_smtp_save", user, host=smtp.get("host"))
                confInfo["result"].append("config", json.dumps(cfg, ensure_ascii=False))
            elif op == "save_tickets":
                cfg = copilot_notify.save_tickets(kv, sk, self._json_arg("tickets"))
                audit_record("tickets_save", user, provider=(cfg.get("tickets") or {}).get("provider"))
                confInfo["result"].append("config", json.dumps(cfg, ensure_ascii=False))
            elif op == "tickets_test":
                # The HTTP client is Enterprise code: without a license there is
                # nothing to test with. Saving the settings needs none.
                self._require_feature('ticketing')
                tickets = load_ee("tickets", self)
                tcfg, token = copilot_notify.tickets_context(kv, sk)
                r = tickets.test_connection(tcfg, token)
                confInfo["result"].append("ok", "true")
                confInfo["result"].append("detail", r.get("detail", ""))
            elif op == "create_ticket":
                # Generic entry: the caller already has the markdown (report page,
                # investigation dialog). copilot_investigate / copilot_incident wrap
                # this with server-side rendering.
                a = lambda k: (self.callerArgs.data.get(k, [""]) or [""])[0]  # noqa: E731
                doc = create_ticket(self, sk, kv, kind=a("kind") or "incident", title=a("title"),
                                    markdown=a("markdown"), severity=a("severity"), ref=a("ref"),
                                    links=a("links"))
                confInfo["result"].append("ticket", json.dumps(doc, ensure_ascii=False))
            elif op == "retry_delivery":
                did = (self.callerArgs.data.get("id", [""]) or [""])[0]
                if not did:
                    raise admin.ArgValidationException("id is required")
                copilot_notify.retry_delivery(kv, did)
                audit_record("notify_retry_delivery", user, delivery_id=did)
                confInfo["result"].append("ok", "true")
            else:
                raise admin.ArgValidationException(f"unknown op: {op}")

        except channels.ChannelError as e:
            raise ApiError("channel_error", reason=str(e))
        except TicketError as e:
            raise ApiError(e.code, **e.api_params())
        except ValueError as e:
            # config validation (bad webhook / periods / threshold) -> user error
            raise admin.ArgValidationException(str(e))
        except admin.ArgValidationException:
            raise
        except admin.AdminManagerException:
            raise
        except Exception:
            logger.exception("copilot_notify error")
            raise ApiError("internal_error_logged")

    def _json_arg(self, name):
        raw = (self.callerArgs.data.get(name, [""]) or [""])[0]
        if not raw or not raw.strip():
            raise admin.ArgValidationException(f"{name} is required")
        try:
            val = json.loads(raw)
        except (TypeError, ValueError) as e:
            raise admin.ArgValidationException(f"{name} must be JSON: {e}")
        if not isinstance(val, dict):
            raise admin.ArgValidationException(f"{name} must be a JSON object")
        return val

    def _test_send(self, sk, kv, tid):
        """Send a probe card straight to the target (bypasses the outbox) so the
        admin gets an immediate config-valid signal."""
        import copilot_secrets
        cfg = copilot_notify._read_config(kv)
        target = next((t for t in cfg.get("targets", []) if t.get("id") == tid), None)
        if not target:
            raise admin.ArgValidationException(f"target not found: {tid}")
        ch = channels.normalize_channel(target)
        secret = None
        if ch == "email":
            if (cfg.get("smtp") or {}).get("password_set"):
                secret = copilot_secrets.get_secret(sk, copilot_notify.SMTP_SECRET_KEY) or None
        elif target.get("secret_set"):
            secret = copilot_secrets.get_secret(sk, copilot_notify._secret_key(tid)) or None
        lang = copilot_notify.notify_language(sk)
        probe = ({"rule_name": "RST test notification",
                  "recommendation": "This is a test notification from RST AI Copilot for Splunk."}
                 if lang == "en" else
                 {"rule_name": "RST 测试通知", "recommendation": "这是一条来自 RST AI Copilot for Splunk 的测试通知。"})
        body = channels.render_alert(ch, {"severity": "info", **probe},
                                     base_url=copilot_notify._base_url(), lang=lang)
        channels.send(channels.send_fields(target, smtp=cfg.get("smtp")), body, secret=secret)


if __name__ == "__main__":
    admin.init(CopilotNotifyHandler, admin.CONTEXT_NONE)
