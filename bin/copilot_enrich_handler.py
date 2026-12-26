# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Asset/identity enrichment REST handler (the Elastic edition /api/admin/enrichment/* equivalent).
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_enrich.

GET  op=status (default)              sources probed (es_lookups / csv tables)
GET  op=summary                       row counts + coverage over recent alerts
GET  op=entries kind= [q limit after] one page of imported rows
POST op=import_assets|import_identities csv=<text>

Write-gated by capability.write=copilot_admin in restmap.conf."""

import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base
from copilot_api_errors import ApiError

import copilot_alerts
import copilot_enrich
import splunk.entity as entity
from copilot_kvstore import KVStore
from copilot_schema import oneshot
from copilot_audit import record as audit_record

logger = logging.getLogger(__name__)

MAX_CSV_LEN = copilot_enrich.MAX_BYTES


class CopilotEnrichHandler(copilot_base.CopilotBaseHandler):
    WRITE_CAP = copilot_base.CAP_ADMIN  # CSV import feeds every analyst's prompts

    def setup(self):
        for arg in ("op", "csv", "kind", "q", "limit", "after"):
            self.supportedArgs.addOptArg(arg)

    def _arg(self, key, default=None):
        vals = self.callerArgs.data.get(key) if self.callerArgs and self.callerArgs.data else None
        v = vals[0] if vals else None
        return v.strip() if isinstance(v, str) and v.strip() else default

    def handleList(self, confInfo):
        try:
            sk = self.getSessionKey()
            kv = KVStore(sk)
            op = self._arg("op", "status")
            if op == "status":
                assets = len(kv.query(copilot_enrich.ASSETS_COLL, limit=1))
                idents = len(kv.query(copilot_enrich.IDENTITIES_COLL, limit=1))
                es = bool(copilot_enrich._es_probe(sk))
                # Legacy flat keys kept; `sources` is the Elastic edition shape the page reads.
                confInfo["result"].append("assets_present", "true" if assets else "false")
                confInfo["result"].append("identities_present", "true" if idents else "false")
                confInfo["result"].append("es_lookups", "true" if es else "false")
                confInfo["result"].append("sources", json.dumps({
                    "es_lookup": es, "csv_assets": bool(assets), "csv_identities": bool(idents)}))
            elif op == "summary":
                confInfo["result"].append("counts", json.dumps(copilot_enrich.counts(kv)))
                confInfo["result"].append("coverage", json.dumps(
                    copilot_enrich.coverage(self._recent_alerts(sk), sk, kv)))
            elif op == "entries":
                try:
                    page = copilot_enrich.list_entries(
                        self._arg("kind", "assets"), self._arg("q"),
                        self._arg("limit", "50"), self._arg("after", "0"), kv)
                except ValueError as e:
                    raise admin.ArgValidationException(str(e))
                confInfo["result"].append("total", str(page["total"]))
                confInfo["result"].append("rows", json.dumps(page["rows"], ensure_ascii=False))
                confInfo["result"].append("next", "" if page["next"] is None else str(page["next"]))
            else:
                raise admin.ArgValidationException(f"unknown op: {op}")
        except admin.ArgValidationException:
            raise
        except Exception:
            logger.exception("copilot_enrich list error")
            raise ApiError("internal_error_logged")

    def _recent_alerts(self, sk):
        """Newest alerts from the feed index (same source as copilot_alerts), for
        the coverage sample. Missing index → empty sample, never a 500."""
        try:
            ent = entity.getEntity("configs/conf-copilot", "alerts", namespace="rst_splunk_ai_copilot",
                                   owner="nobody", sessionKey=sk)
            index = copilot_alerts.index_name(dict(ent))
        except Exception:
            index = copilot_alerts.index_name(None)
        spl = copilot_alerts.list_spl(index, limit=copilot_enrich.COVERAGE_SAMPLE, severity=None,
                                      rule=None, since=None, until=None, before=None)
        try:
            rows = oneshot(sk, spl, count=copilot_enrich.COVERAGE_SAMPLE)
        except Exception as e:  # noqa: BLE001
            logger.info("coverage sample skipped: %s", e)
            return []
        return [copilot_alerts.row_to_alert(r, index) for r in rows]

    def handleCreate(self, confInfo):
        try:
            op = (self.callerArgs.data.get("op", [""]) or [""])[0]
            sk = self.getSessionKey()
            user = getattr(self, "userName", None) or "unknown"

            if op in ("import_assets", "import_identities"):
                kind = "assets" if op == "import_assets" else "identities"
                csv_text = (self.callerArgs.data.get("csv", [""]) or [""])[0]
                if not csv_text or not csv_text.strip():
                    raise admin.ArgValidationException("csv is required")
                if len(csv_text) > MAX_CSV_LEN:
                    raise admin.ArgValidationException(f"csv exceeds {MAX_CSV_LEN} bytes")
                try:
                    result = copilot_enrich.import_csv(csv_text, kind, KVStore(sk))
                except copilot_enrich.CsvImportError as e:
                    # Validation failure is user error, not a 500.
                    raise admin.ArgValidationException(str(e))
                confInfo["result"].append("indexed", str(result["indexed"]))
                confInfo["result"].append("collection", result["collection"])
                audit_record("enrich_import", user, kind=kind, indexed=result["indexed"])
            else:
                raise admin.ArgValidationException(f"unknown op: {op}")

        except admin.ArgValidationException:
            raise
        except admin.AdminManagerException:
            raise
        except Exception:
            logger.exception("copilot_enrich error")
            raise ApiError("internal_error_logged")


if __name__ == "__main__":
    admin.init(CopilotEnrichHandler, admin.CONTEXT_NONE)
