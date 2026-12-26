# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Knowledge base REST handler — upload/list/delete KB docs and preview
keyword retrieval. Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_kb."""

import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base
from copilot_api_errors import ApiError
from copilot_audit import record as audit_record
import copilot_kb
import copilot_kb_sync

logger = logging.getLogger(__name__)

# Single source: the chunker enforces the same ceiling on the way in, so a
# second literal here could drift and start rejecting text the store accepts
# (or vice versa).
MAX_TEXT_LEN = copilot_kb.MAX_DOC_CHARS


def _parse_metadata(raw):
    """Optional JSON object of short string tags. Anything else → None (never 500 on a
    bad label; the doc itself is what matters)."""
    if not raw:
        return None
    try:
        obj = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    out = {}
    for key, val in list(obj.items())[:6]:
        key = str(key)[:64]
        if key and val not in (None, ""):
            out[key] = val if isinstance(val, (str, int, float, bool)) else str(val)
            if isinstance(out[key], str):
                out[key] = out[key][:200]
    return out or None


class CopilotKbHandler(copilot_base.CopilotBaseHandler):
    """Subclasses CopilotBaseHandler, not admin.MConfigHandler: add/search call
    copilot_embeddings against a paid endpoint, so they belong behind the same
    license gate + per-user rate limit as every other spend-incurring path.
    Reads (handleList) stay ungated — listing titles costs nothing."""

    def setup(self):
        for arg in ("op", "title", "text", "doc_id", "query", "metadata", "k", "kinds"):
            self.supportedArgs.addOptArg(arg)

    def handleList(self, confInfo):
        # GET → list docs (+ last Splunk-object sync state, so the page shows
        # "synced N objects at T" without a second round trip)
        try:
            sk = self.getSessionKey()
            docs = copilot_kb.list_docs(sk)
            confInfo["result"].append("docs", json.dumps(docs, ensure_ascii=False))
            confInfo["result"].append("sync", json.dumps(self._sync_status(sk), ensure_ascii=False))
        except Exception:
            logger.exception("copilot_kb list error")
            raise ApiError("internal_error_logged")

    def handleCreate(self, confInfo):
        try:
            op = (self.callerArgs.data.get("op", ["add"]) or ["add"])[0] or "add"
            self._enforce_rate_limit()
            self._gate_op(op, admin=("delete", "sync_objects", "clear_objects", "reindex"), write=("add",))
            sk = self.getSessionKey()
            user = getattr(self, "userName", None) or "unknown"

            if op == "add":
                title = (self.callerArgs.data.get("title", [""]) or [""])[0]
                text = (self.callerArgs.data.get("text", [""]) or [""])[0]
                if not text or not text.strip():
                    raise admin.ArgValidationException("text is required")
                if len(text) > MAX_TEXT_LEN:
                    raise admin.ArgValidationException(f"text exceeds {MAX_TEXT_LEN} chars")
                metadata = _parse_metadata((self.callerArgs.data.get("metadata", [""]) or [""])[0])
                doc_id, n = copilot_kb.add_doc(sk, title, text, user, metadata=metadata)
                audit_record("kb_add", user, doc_id=doc_id, title=title[:120], chunks=n)
                confInfo["result"].append("doc_id", doc_id or "")
                confInfo["result"].append("chunks", str(n))
                confInfo["result"].append("total_chars", str(len(text)))

            elif op == "delete":
                doc_id = (self.callerArgs.data.get("doc_id", [None]) or [None])[0]
                if not doc_id:
                    raise admin.ArgValidationException("doc_id is required")
                ok = copilot_kb.delete_doc(sk, doc_id)
                if ok:
                    audit_record("kb_delete", user, doc_id=doc_id)
                confInfo["result"].append("deleted", "true" if ok else "false")

            elif op == "search":
                query = (self.callerArgs.data.get("query", [""]) or [""])[0]
                try:
                    k = int((self.callerArgs.data.get("k", ["5"]) or ["5"])[0] or 5)
                except ValueError:
                    k = 5
                hits = copilot_kb.retrieve(sk, query, k=max(1, min(k, 20)), user=user)
                confInfo["result"].append("hits", json.dumps(hits, ensure_ascii=False))

            elif op == "sync_objects":
                raw = (self.callerArgs.data.get("kinds", [""]) or [""])[0]
                kinds = tuple(k.strip() for k in raw.split(",") if k.strip() in copilot_kb_sync.KINDS)                     or copilot_kb_sync.KINDS
                counts = copilot_kb_sync.run(sk, kinds, user=user)
                from copilot_kvstore import KVStore
                KVStore(sk).upsert("copilot_state", copilot_kb_sync.STATE_KEY,
                                   {"ts": __import__("time").time(), "counts": counts, "kinds": list(kinds)})
                for key, val in counts.items():
                    confInfo["result"].append(key, json.dumps(val) if isinstance(val, list) else str(val))

            elif op == "reindex":
                # One bounded pass (k = max vectors, default [embeddings]
                # reindex_batch); call again while remaining > 0 and not error.
                # The tick does the same automatically.
                try:
                    k = int((self.callerArgs.data.get("k", [""]) or [""])[0] or 0) or None
                except ValueError:
                    k = None
                res = copilot_kb.reindex(sk, limit=None if k is None else max(1, min(k, 500)), user=user)
                for key, val in res.items():
                    confInfo["result"].append(key, json.dumps(val) if isinstance(val, bool) else str(val))

            elif op == "clear_objects":
                ok = copilot_kb.delete_by_source(sk, copilot_kb_sync.SOURCE)
                if ok:
                    audit_record("kb_clear_objects", user)
                confInfo["result"].append("cleared", "true" if ok else "false")

            else:
                raise admin.ArgValidationException(f"unknown op: {op}")

        except admin.ArgValidationException:
            raise
        except admin.AdminManagerException:
            raise
        except Exception:
            logger.exception("copilot_kb error")
            raise ApiError("internal_error_logged")


    def _sync_status(self, sk):
        """{last_ts, counts, scheduled, interval_hours} — never raises."""
        try:
            from copilot_kvstore import KVStore
            last = KVStore(sk).get("copilot_state", copilot_kb_sync.STATE_KEY) or {}
        except Exception:
            last = {}
        conf = copilot_kb_sync._conf()
        return {"last_ts": last.get("ts"), "counts": last.get("counts") or {},
                "scheduled": str(conf.get("enabled", "0")).lower() in ("1", "true", "yes"),
                "interval_hours": conf.get("interval_hours") or "24"}


if __name__ == "__main__":
    admin.init(CopilotKbHandler, admin.CONTEXT_NONE)
