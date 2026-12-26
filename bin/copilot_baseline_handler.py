# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Baseline compliance admin endpoint.

Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_baseline.
restmap gates writes with capability.write=copilot_admin.

  GET  (handleList):   op=overview(default) | summary | runs | results | rules | hosts | field_map
  POST (handleCreate): op=run | import_rules | delete_rule   (admin-write)

Reads go through the KV store; a manual run drives copilot_baseline_engine
(same code path the daily tick uses). Rule import validates each payload with
the shared pure validator before it can drive real security verdicts.
"""

import json
import logging
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base
from copilot_api_errors import ApiError

import copilot_baseline_data as data
import copilot_baseline_engine as engine
import copilot_baseline_store as store
from copilot_audit import record as audit_record
from copilot_baseline_core import validate_rule_payload
from copilot_kvstore import KVStore

logger = logging.getLogger(__name__)


_CIS_PACK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "baseline_rules_cis.json")
_builtin_ids_cache: frozenset | None = None


def _builtin_ids() -> frozenset:
    """rule_ids of the bundled CIS pack. Every KV rule listed as source "kv",
    so the Rules tab showed custom rules as built-in too."""
    global _builtin_ids_cache
    if _builtin_ids_cache is None:
        try:
            with open(_CIS_PACK, encoding="utf-8") as fh:
                _builtin_ids_cache = frozenset(str(r.get("rule_id")) for r in json.load(fh) if isinstance(r, dict))
        except (OSError, ValueError):
            _builtin_ids_cache = frozenset()
    return _builtin_ids_cache


def _rule_source(rule_id) -> str:
    return "builtin" if str(rule_id) in _builtin_ids() else "custom"


def _rule_doc(d):
    """Flat KV rule → the Elastic edition BaselineRuleDoc (judge / collect nested, enabled bool)."""
    try:
        r = store.rule_from_kv(d)
    except Exception:  # noqa: BLE001 — a bad row still lists, so it can be deleted
        return {k: v for k, v in d.items() if not k.startswith("_")}
    return {
        "rule_id": r.rule_id, "title": r.title, "category": r.category, "platform": r.platform,
        "severity": r.severity, "judge": r.judge.as_dict(),
        "collect": {"query": r.collect_query, "query_name": r.query_name,
                    "coverage_query": r.coverage_query},
        "standard_refs": list(r.standard_refs), "remediation_template": r.remediation_template,
        "depends_on": r.depends_on, "enabled": r.enabled, "source": _rule_source(r.rule_id),
    }


class CopilotBaselineHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for arg in ("op", "run_id", "host", "verdict", "limit", "hosts", "rules", "rule_id", "platform"):
            self.supportedArgs.addOptArg(arg)

    def _arg(self, key, default=None):
        vals = self.callerArgs.data.get(key) if self.callerArgs and self.callerArgs.data else None
        return (vals[0] if vals else default) if vals is not None else default

    # ---- reads -------------------------------------------------------------
    def handleList(self, confInfo):
        try:
            sk = self.getSessionKey()
            kv = KVStore(sk)
            op = self._arg("op", "overview")
            if op == "overview":
                latest = store.latest_run(kv)
                runs = store.list_runs(kv, size=20)
                rules = store.list_all_rules(kv)
                confInfo["result"].append("latest_run", json.dumps(latest or {}, ensure_ascii=False))
                confInfo["result"].append("runs", json.dumps(runs, ensure_ascii=False))
                confInfo["result"].append("rule_count", str(len(rules)))
            elif op == "summary":
                # the Elastic edition /api/baseline/summary: {run: latest | null}
                confInfo["result"].append("run", json.dumps(store.latest_run(kv) or None, ensure_ascii=False))
            elif op == "runs":
                confInfo["result"].append("runs", json.dumps(store.list_runs(kv, size=self._limit(200)), ensure_ascii=False))
            elif op == "hosts":
                hosts = data.list_hosts(data._default_search(sk))
                confInfo["result"].append("hosts", json.dumps(hosts, ensure_ascii=False))
            elif op == "field_map":
                # the Elastic edition /api/baseline/field-map: what the engine resolved for host id + host source.
                confInfo["result"].append("field_map", json.dumps(data.detect().as_dict(), ensure_ascii=False))
            elif op == "results":
                results = store.list_results(
                    kv, run_id=self._arg("run_id") or None, host=self._arg("host") or None,
                    verdict=self._arg("verdict") or None, size=self._limit(2000))
                # Page reads judge/collect nested like the Elastic edition; rules are flat in KV.
                confInfo["result"].append("count", str(len(results)))
                confInfo["result"].append("results", json.dumps(results, ensure_ascii=False))
            elif op == "rules":
                rules = [_rule_doc(d) for d in store.list_all_rules(kv, platform=self._arg("platform") or None)]
                confInfo["result"].append("rules", json.dumps(rules, ensure_ascii=False))
            else:
                raise admin.ArgValidationException(f"unknown op: {op}")
        except admin.ArgValidationException:
            raise
        except Exception:
            logger.exception("copilot_baseline list error")
            raise ApiError("internal_error_logged")

    def _limit(self, default):
        try:
            return int(self._arg("limit", str(default)) or default)
        except (TypeError, ValueError):
            return default

    # ---- writes (capability.write=copilot_admin) ---------------------------
    def handleCreate(self, confInfo):
        try:
            sk = self.getSessionKey()
            kv = KVStore(sk)
            op = self._arg("op", "run")
            self._gate_op(op, admin=("import_rules", "import_defaults", "delete_rule"), write=("run", "preview_rule"))
            if op == "run":
                hosts_raw = (self._arg("hosts") or "").strip()
                hosts = [h.strip() for h in hosts_raw.split(",") if h.strip()] or None
                run_id = "manual-" + uuid.uuid4().hex[:12]
                summary = engine.run_baseline(sk, run_id, hosts=hosts, kv=kv)
                confInfo["result"].append("summary", json.dumps(summary, ensure_ascii=False))
            elif op == "preview_rule":
                confInfo["result"].append("preview", json.dumps(self._preview_rule(sk, kv), ensure_ascii=False))
            elif op == "import_rules":
                confInfo["result"].append("result", json.dumps(self._audited(self._import_rules(kv)), ensure_ascii=False))
            elif op == "import_defaults":
                confInfo["result"].append("result", json.dumps(self._audited(self._import_defaults(kv)), ensure_ascii=False))
            elif op == "delete_rule":
                rid = (self._arg("rule_id") or "").strip()
                if not rid:
                    raise admin.ArgValidationException("rule_id is required")
                ok = store.delete_rule(kv, rid)
                if ok:
                    audit_record("baseline_rule_delete", getattr(self, "userName", None), rule_id=rid)
                confInfo["result"].append("deleted", "1" if ok else "0")
            else:
                raise admin.ArgValidationException(f"unknown op: {op}")
        except admin.ArgValidationException:
            raise
        except admin.AdminManagerException:
            raise
        except Exception:
            logger.exception("copilot_baseline write error")
            raise ApiError("internal_error_logged")

    def _audited(self, result):
        if result["imported"]:
            audit_record("baseline_rule_import", getattr(self, "userName", None),
                         count=result["imported_count"], rule_ids=result["imported"][:50])
        return result

    def _import_defaults(self, kv):
        """Import the bundled CIS starter rule pack (bin/baseline_rules_cis.json)."""
        path = os.path.join(os.path.dirname(__file__), "baseline_rules_cis.json")
        try:
            with open(path, encoding="utf-8") as fh:
                payload = json.load(fh)
        except (OSError, ValueError) as e:
            raise admin.AdminManagerException(f"internal_error: 无法读取内置规则集: {e}")
        imported, errors = [], []
        for i, d in enumerate(payload):
            try:
                rule = validate_rule_payload(d)
                store.upsert_rule(kv, rule)
                imported.append(rule.rule_id)
            except ValueError as e:
                errors.append({"index": i, "rule_id": (d or {}).get("rule_id"), "error": str(e)})
        return {"imported": imported, "imported_count": len(imported), "errors": errors}

    def _preview_rule(self, sk, kv):
        """存前试跑（dry-run）：跑该规则 collect_query、逐主机判定，不写 KV。
        校验错误 → ArgValidationException（面向用户中文）。"""
        raw = self._arg("rules") or ""
        try:
            payload = json.loads(raw)
        except (TypeError, ValueError) as e:
            raise admin.ArgValidationException(f"rules 不是合法 JSON: {e}")
        if isinstance(payload, list):
            payload = payload[0] if payload else {}
        hosts_raw = (self._arg("hosts") or "").strip()
        hosts = [h.strip() for h in hosts_raw.split(",") if h.strip()] or None
        try:
            return engine.preview_rule(sk, payload, hosts=hosts, kv=kv)
        except ValueError as e:
            raise admin.ArgValidationException(str(e))

    def _import_rules(self, kv):
        """Validate each rule payload with the shared pure validator, upsert the
        good ones, and report per-rule errors instead of failing the whole batch."""
        raw = self._arg("rules") or "[]"
        try:
            payload = json.loads(raw)
        except (TypeError, ValueError) as e:
            raise admin.ArgValidationException(f"rules 不是合法 JSON: {e}")
        if isinstance(payload, dict):
            payload = [payload]
        if not isinstance(payload, list):
            raise admin.ArgValidationException("rules 需为 JSON 数组或对象")
        imported, errors = [], []
        for i, d in enumerate(payload):
            try:
                rule = validate_rule_payload(d)
                store.upsert_rule(kv, rule)
                imported.append(rule.rule_id)
            except ValueError as e:
                errors.append({"index": i, "rule_id": (d or {}).get("rule_id"), "error": str(e)})
        return {"imported": imported, "imported_count": len(imported), "errors": errors}


if __name__ == "__main__":
    admin.init(CopilotBaselineHandler, admin.CONTEXT_NONE)
