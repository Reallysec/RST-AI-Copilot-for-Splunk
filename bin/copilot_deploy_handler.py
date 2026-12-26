# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Detection-rule deploy + lifecycle handler.

Deploy writes a generated rule into the app's savedsearches.conf as a DISABLED
draft (is_scheduled=0) for the operator to review and enable. The lifecycle ops
(list / enable / disable / delete / update) manage those deployed rules.

Capability-gated writes (copilot_admin via restmap.conf); GET op=list is a read.
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_deploy.

"Enabled" = the saved search is scheduled (is_scheduled=1) and not disabled.
is_scheduled is the single active toggle (a fresh deploy ships is_scheduled=0).

The app ships NO savedsearches.conf, so every saved search whose eai:acl.app is
this app was deployed here — that's the managed set. Every mutation first
verifies the target is app-owned, so this endpoint can never toggle or delete an
arbitrary global/other-app saved search."""

import json
import logging
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin
import splunk.rest as rest

import copilot_base
from copilot_api_errors import ApiError
from copilot_audit import record as audit_record
from copilot_kvstore import KVStore
from copilot_preview import is_read_only

logger = logging.getLogger(__name__)

APP_NAME = "rst_splunk_ai_copilot"
MAX_SEARCH_LEN = 8000

# alert.severity numeric mapping (matches the UI's toStanza()).
_SEV_MAP = {"info": "2", "low": "3", "medium": "4", "high": "5", "critical": "6"}
_NOTABLE_SEV = {"info": "informational", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}


def _merge_noise_backup(existing, saved: dict, params: dict, fields) -> dict:
    """The backup a noise apply writes before it edits the rule.

    The first apply records the rule as it was. A later apply on the same rule
    (a double click, or suppress then threshold) must not replace that with the
    already-edited rule, or Revert can never get the original back: it keeps the
    first backup's values and only widens the set of changed keys, taking a newly
    touched key's original value from the rule as it is now (still untouched).
    Revert writes back only the changed keys - Free-licence splunkd rejects the
    whole edit when it sees alert.suppress* it does not know."""
    if isinstance(existing, dict) and existing.get("edit") == saved.get("edit"):
        backup = dict(existing)
        before = set(backup.get("changed") or [])
        for k in params:
            if k not in before:
                backup[k] = saved.get(k, "")
        backup["changed"] = sorted(before | set(params))
        return backup
    backup = {k: saved.get(k, "") for k in fields}
    backup["edit"] = saved["edit"]
    backup["ts"] = time.time()
    backup["changed"] = sorted(params)
    return backup


def _trigger_params() -> dict:
    """Fire whenever the search returns a result — the same trigger the UI's stanza
    preview shows (counttype / relation / quantity are these REST names in conf)."""
    return {"alert_type": "number of events", "alert_comparator": "greater than",
            "alert_threshold": "0", "alert.track": "1"}


def _notable_params(name: str, rule: dict) -> dict:
    sev = _NOTABLE_SEV.get(str(rule.get("severity", "")).lower(), "medium")
    return {"actions": "notable", "action.notable": "1",
            "action.notable.param.rule_title": name[:200],
            "action.notable.param.severity": sev}
_SEV_REV = {v: k for k, v in _SEV_MAP.items()}


def _saved_url(name=""):
    base = f"/servicesNS/nobody/{APP_NAME}/saved/searches"
    return f"{base}/{name}" if name else base


def _truthy(v) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "on")


class CopilotDeployHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        # NOT "name" — that form field is reserved/consumed by the admin_external
        # framework; registering it errors "Name parameter is automatically
        # provided". The saved-search name travels as rule_name.
        for arg in ("rule", "op", "rule_name",
                    # op=save_search（首页「保存为 Report / Alert」）
                    "kind", "spl", "cron", "description", "earliest", "latest",
                    # op=suppress_apply（降噪建议一键应用）
                    "suggestion"):
            self.supportedArgs.addOptArg(arg)

    def _arg(self, key, default=None):
        vals = self.callerArgs.data.get(key) if self.callerArgs and self.callerArgs.data else None
        return (vals[0] if vals else default) if vals is not None else default

    def _safe_name(self, name):
        """Reject a saved-search name that could escape its REST path (e.g. a
        `../` traversal that redirects the POST/DELETE to another entity).

        ponytail: block path separators + traversal + control chars, not the
        project's ASCII-only is_safe_name. Splunk saved-search names legitimately
        carry spaces and Unicode (e.g. Chinese report names — see
        test_save_search), and is_safe_name would reject those valid names while
        adding nothing the traversal check doesn't already cover."""
        if "/" in name or "\\" in name or ".." in name or any(ord(c) < 0x20 for c in name):
            raise admin.ArgValidationException(f"invalid saved search name: {name!r}")
        return name

    # ---- reads -------------------------------------------------------------
    def handleList(self, confInfo):
        try:
            op = self._arg("op", "status")
            if op == "list":
                sk = self.getSessionKey()
                confInfo["result"].append("rules", json.dumps(self._list_rules(sk), ensure_ascii=False))
            elif op == "mitre_coverage":
                # 全站 saved searches（含 ES 关联搜索、其它 app），不只本 App 的：
                # 覆盖图要回答「这个技术有没有人在测」，不是「本 App 测了没」。
                # 无授权闸 —— 只读元数据、不调模型，对我们零边际成本，社区版也有
                # （见 PRODUCT.md Editions）。
                import copilot_mitre
                sk = self.getSessionKey()
                _resp, content = rest.simpleRequest(
                    "/servicesNS/-/-/saved/searches?output_mode=json&count=0"
                    "&f=description&f=action.correlationsearch.annotations"
                    "&f=action.notable.param.mitre_attack&f=is_scheduled&f=disabled",
                    sessionKey=sk, method="GET", raiseAllErrors=True)
                entries = json.loads(content).get("entry") or []
                cov = copilot_mitre.coverage(entries, APP_NAME)
                confInfo["result"].append("coverage", json.dumps(cov, ensure_ascii=False))
                confInfo["result"].append("attack", json.dumps(
                    {k: copilot_mitre.load()[k] for k in ("attack_version", "tactics", "techniques")},
                    ensure_ascii=False))
            else:
                confInfo["result"].append("status", "ready")
                confInfo["result"].append("endpoint", "POST rule=<DetectionRule json> | op=enable|disable|delete|update rule_name=<saved search>")
        except admin.ArgValidationException:
            raise
        except Exception:
            logger.exception("copilot_deploy list error")
            raise ApiError("internal_error_logged")

    def _list_rules(self, sk):
        """All app-owned saved searches (= copilot-deployed detection rules)."""
        _resp, content = rest.simpleRequest(
            _saved_url() + "?output_mode=json&count=0", sessionKey=sk, method="GET", raiseAllErrors=True)
        data = json.loads(content)
        out = []
        for e in data.get("entry", []):
            acl = e.get("acl") or {}
            if acl.get("app") != APP_NAME:
                continue  # inherited global/other-app search — not ours
            c = e.get("content") or {}
            scheduled = _truthy(c.get("is_scheduled"))
            disabled = _truthy(c.get("disabled"))
            out.append({
                "name": e.get("name"),
                "search": c.get("search") or "",
                "description": c.get("description") or "",
                "cron_schedule": c.get("cron_schedule") or "",
                "earliest": c.get("dispatch.earliest_time") or "",
                "latest": c.get("dispatch.latest_time") or "",
                "severity": _SEV_REV.get(str(c.get("alert.severity") or ""), ""),
                "is_scheduled": scheduled,
                "disabled": disabled,
                "enabled": scheduled and not disabled,
            })
        out.sort(key=lambda r: str(r.get("name") or ""))
        return out

    def _assert_app_owned(self, sk, name):
        """Refuse to mutate a saved search this app didn't deploy."""
        try:
            _resp, content = rest.simpleRequest(
                _saved_url(name) + "?output_mode=json", sessionKey=sk, method="GET", raiseAllErrors=True)
            entry = (json.loads(content).get("entry") or [{}])[0]
            if (entry.get("acl") or {}).get("app") == APP_NAME:
                return
        except Exception as e:
            if "404" in str(e) or "not found" in str(e).lower():
                raise admin.ArgValidationException(f"saved search not found: {name}")
            raise
        raise admin.ArgValidationException(f"'{name}' 不是本应用部署的检测规则，拒绝操作")

    # ---- writes ------------------------------------------------------------
    # Gated per op here, not by restmap capability.write: save_search is an
    # analyst action (write) while rule deploy / toggle / suppression are
    # admin-only, and restmap can only express one capability for the whole
    # endpoint (it blocked analysts from saving a report in 1.7.0).
    def handleCreate(self, confInfo):
        try:
            sk = self.getSessionKey()
            op = self._arg("op", "deploy")
            self._gate_op(op,
                          admin=("deploy", "enable", "disable", "delete", "update",
                                 "suppress_apply", "suppress_revert"),
                          write=("save_search",))
            if op == "deploy":
                self._deploy(sk, confInfo)
            elif op in ("enable", "disable"):
                self._toggle(sk, confInfo, enable=(op == "enable"))
            elif op == "delete":
                self._delete(sk, confInfo)
            elif op == "update":
                self._deploy(sk, confInfo, update=True)
            elif op == "save_search":
                self._save_search(sk, confInfo)
            elif op == "suppress_apply":
                self._suppress_apply(sk, confInfo)
            elif op == "suppress_revert":
                self._suppress_revert(sk, confInfo)
            else:
                raise admin.ArgValidationException(f"unknown op: {op}")
        except admin.ArgValidationException:
            raise
        except admin.AdminManagerException:
            raise
        except Exception as e:
            # splunkd itself refused the saved search (400/409 from saved/searches —
            # e.g. a Free-licence instance rejects `alert.severity`). Surface its
            # message instead of a blank 500; the operator can act on it.
            code = getattr(e, "statusCode", None)
            if code and 400 <= int(code) < 500:
                logger.warning("copilot_deploy rejected by splunkd (%s): %s", code, e)
                ext = getattr(e, "extendedMessages", None) or []
                texts = [m.get("text") for m in ext if isinstance(m, dict) and m.get("text")]
                raise ApiError("deploy_rejected", reason=(texts[0] if texts else str(getattr(e, "msg", e)))[:300])
            logger.exception("copilot_deploy error")
            raise ApiError("internal_error_logged")

    def _deploy(self, sk, confInfo, update=False):
        raw = (self._arg("rule") or "").strip()
        if not raw:
            raise admin.ArgValidationException("rule is required")
        try:
            rule = json.loads(raw)
        except (TypeError, ValueError) as e:
            raise admin.ArgValidationException(f"rule must be JSON: {e}")
        if not isinstance(rule, dict):
            raise admin.ArgValidationException("rule must be a JSON object")

        name = str(rule.get("name", "")).strip()[:200]
        search = str(rule.get("search", "")).strip()
        if not name:
            raise admin.ArgValidationException("rule.name is required")
        self._safe_name(name)
        if not search:
            raise admin.ArgValidationException("rule.search is required")
        if len(search) > MAX_SEARCH_LEN:
            raise admin.ArgValidationException(f"rule.search exceeds {MAX_SEARCH_LEN} chars")
        # Defense in depth: never persist a saved search that carries a
        # write/destructive command (applies to edits too).
        ok, reason = is_read_only(search)
        if not ok:
            raise admin.ArgValidationException(f"rule.search is not read-only: {reason}")

        params = {
            "search": search,
            "description": str(rule.get("description", ""))[:1000],
            "cron_schedule": str(rule.get("cron_schedule", "")),
            "dispatch.earliest_time": str(rule.get("earliest", "")),
            "dispatch.latest_time": str(rule.get("latest", "")),
            "alert.severity": _SEV_MAP.get(str(rule.get("severity", "")).lower(), "3"),
        }
        if update and str(rule.get("severity", "")).lower() not in _SEV_MAP:
            # An edit that didn't pick a severity keeps the stored one (it may be
            # a value the UI has no name for) instead of resetting it.
            del params["alert.severity"]
        params.update(_trigger_params())
        mitre = rule.get("mitre")
        if isinstance(mitre, list) and mitre:
            params["description"] = (params["description"] + f"\nMITRE: {', '.join(map(str, mitre))}")[:1000]
        # The notable action only exists with Enterprise Security; asking Splunk for
        # an undefined alert action fails the whole save, so without ES the rule is
        # deployed as a plain alert and the UI is told the notable was left out.
        notable = "off"
        if _truthy(rule.get("notable")):
            import copilot_alerts
            if copilot_alerts.es_app_installed(sk, timeout=10):
                params.update(_notable_params(name, rule))
                notable = "on"
            else:
                notable = "no_es"

        if update:
            # Edit in place — preserve the current scheduled/enabled state
            # (don't silently disable a running rule when the operator tweaks SPL).
            self._assert_app_owned(sk, name)
            rest.simpleRequest(_saved_url(name), sessionKey=sk, method="POST",
                               postargs=params, raiseAllErrors=True)
            updated = True
        else:
            # Fresh deploy — DISABLED draft (is_scheduled=0); operator enables it.
            params["is_scheduled"] = "0"
            updated = self._upsert(sk, name, params)

        confInfo["result"].append("ok", "true")
        confInfo["result"].append("saved_search", name)
        confInfo["result"].append("updated", "true" if updated else "false")
        confInfo["result"].append("notable", notable)
        audit_record("deploy" if not update else "deploy_update",
                     getattr(self, "userName", None), saved_search=name,
                     updated=updated, rule_severity=rule.get("severity"), notable=notable)

    def _toggle(self, sk, confInfo, enable):
        name = (self._arg("rule_name") or "").strip()
        if not name:
            raise admin.ArgValidationException("name is required")
        self._safe_name(name)
        self._assert_app_owned(sk, name)
        # is_scheduled is the active toggle. Do NOT POST `disabled` — it is not a
        # settable key on a saved search (400); deploy never disables the object,
        # so it stays enabled/editable, just unscheduled when paused. Enabling a
        # rule with no cron_schedule is rejected by Splunk (can't schedule without
        # one) — generated detection rules always carry a cron.
        rest.simpleRequest(_saved_url(name), sessionKey=sk, method="POST",
                           postargs={"is_scheduled": "1" if enable else "0"}, raiseAllErrors=True)
        confInfo["result"].append("ok", "true")
        confInfo["result"].append("saved_search", name)
        confInfo["result"].append("enabled", "true" if enable else "false")
        audit_record("deploy_" + ("enable" if enable else "disable"),
                     getattr(self, "userName", None), saved_search=name)

    def _delete(self, sk, confInfo):
        name = (self._arg("rule_name") or "").strip()
        if not name:
            raise admin.ArgValidationException("name is required")
        self._safe_name(name)
        self._assert_app_owned(sk, name)
        rest.simpleRequest(_saved_url(name), sessionKey=sk, method="DELETE", raiseAllErrors=True)
        confInfo["result"].append("ok", "true")
        confInfo["result"].append("deleted", name)
        audit_record("deploy_delete", getattr(self, "userName", None), saved_search=name)

    # ---- 首页「保存为 Report / Alert」 ------------------------------------
    # 存到用户自己在 search app 下的 saved/searches（不是本 app 的 nobody 命名
    # 空间）：用户打开 Splunk 的 Reports / Alerts 页就能看到、能改，这才是
    # "保存"的含义。规则部署仍走 _deploy（app 级、nobody 拥有）。
    def _save_search(self, sk, confInfo):
        self._require_capability(copilot_base.CAP_WRITE)
        kind = (self._arg("kind") or "report").strip().lower()
        if kind not in ("report", "alert"):
            raise admin.ArgValidationException("kind must be report or alert")
        name = (self._arg("rule_name") or "").strip()
        spl = (self._arg("spl") or "").strip()
        if not name or not spl:
            raise admin.ArgValidationException("rule_name and spl are required")
        self._safe_name(name)
        if len(spl) > MAX_SEARCH_LEN:
            raise admin.ArgValidationException(f"spl exceeds {MAX_SEARCH_LEN} chars")
        ok, reason = is_read_only(spl)
        if not ok:
            raise ApiError("deploy_rejected", reason=reason)
        user = getattr(self, "userName", None) or "nobody"
        params = {
            "search": spl,
            "description": (self._arg("description") or "")[:500],
            "dispatch.earliest_time": self._arg("earliest") or "-24h",
            "dispatch.latest_time": self._arg("latest") or "now",
        }
        if kind == "alert":
            cron = (self._arg("cron") or "").strip() or "*/15 * * * *"
            params.update({
                "is_scheduled": "1", "cron_schedule": cron,
                "alert_type": "number of events", "alert_comparator": "greater than",
                "alert_threshold": "0", "alert.track": "1",
            })
        else:
            params["is_scheduled"] = "0"
        base = f"/servicesNS/{user}/search/saved/searches"
        try:
            rest.simpleRequest(base, sessionKey=sk, method="POST",
                               postargs={**params, "name": name}, raiseAllErrors=True)
            updated = False
        except Exception as e:
            if "already exists" not in str(e).lower() and "409" not in str(e):
                raise
            rest.simpleRequest(f"{base}/{name}", sessionKey=sk, method="POST",
                               postargs=params, raiseAllErrors=True)
            updated = True
        audit_record("save_search", user, kind=kind, saved_search=name, updated=updated)
        confInfo["result"].append("ok", "true")
        confInfo["result"].append("kind", kind)
        confInfo["result"].append("saved_search", name)
        confInfo["result"].append("updated", "true" if updated else "false")
        confInfo["result"].append("url", f"/app/search/{'alert' if kind == 'alert' else 'report'}?s="
                                  + f"/servicesNS/{user}/search/saved/searches/{name}")

    # ---- 降噪建议一键应用 / 撤销（admin）------------------------------------
    # 规则多半是 ES 关联搜索（在 ES 的 app 里），所以这里不做 app 归属检查，
    # 用 saved search 自己的 edit 路径写回；改前把四个字段备份到 copilot_state
    # （kind=noise_backup，按 rule_name），撤销就是把备份写回去。
    def _suppress_apply(self, sk, confInfo):
        import copilot_noise
        from copilot_state_handler import state_put

        self._require_capability(copilot_base.CAP_ADMIN)
        name = (self._arg("rule_name") or "").strip()
        try:
            sug = json.loads(self._arg("suggestion") or "{}")
            if not isinstance(sug, dict):
                raise ValueError
        except ValueError:
            raise admin.ArgValidationException("suggestion must be a JSON object")
        if not name or sug.get("kind") not in copilot_noise.SUGGESTION_KINDS:
            raise admin.ArgValidationException("rule_name and a suggestion.kind of threshold|suppress|exclude are required")
        saved = copilot_noise.find_saved_search(sk, name)
        if not saved or not saved.get("edit"):
            raise admin.ArgValidationException(f"saved search not found: {name}")
        if sug["kind"] == "suppress":
            fields = [str(f).strip() for f in (sug.get("fields") or []) if str(f).strip()]
            if not fields:
                raise admin.ArgValidationException("suppress suggestion needs fields")
            params = copilot_noise.suppress_params(fields, str(sug.get("period") or "1h")[:10])
        else:
            spl = str(sug.get("spl") or "").strip()
            if not spl or len(spl) > MAX_SEARCH_LEN:
                raise admin.ArgValidationException("suggestion.spl is required")
            ok, reason = is_read_only(spl)
            if not ok:
                raise ApiError("deploy_rejected", reason=reason)
            params = {"search": spl}
        from copilot_state_handler import state_get

        user = getattr(self, "userName", None) or "nobody"
        kv = KVStore(sk)
        backup = _merge_noise_backup(state_get(kv, user, "noise_backup", name), saved, params,
                                     copilot_noise.SAVED_SEARCH_FIELDS)
        # 备份写不进去就不动规则 —— 没有回滚路径的改动不做。
        state_put(kv, user, "noise_backup", name, json.dumps(backup, ensure_ascii=False))
        rest.simpleRequest(saved["edit"], sessionKey=sk, method="POST", postargs=params, raiseAllErrors=True)
        audit_record("noise_apply", user, rule=name, kind=sug["kind"], app=saved.get("app"))
        confInfo["result"].append("ok", "true")
        confInfo["result"].append("saved_search", name)
        confInfo["result"].append("kind", sug["kind"])

    def _suppress_revert(self, sk, confInfo):
        import copilot_noise
        from copilot_state_handler import state_delete, state_get

        self._require_capability(copilot_base.CAP_ADMIN)
        name = (self._arg("rule_name") or "").strip()
        if not name:
            raise admin.ArgValidationException("rule_name is required")
        user = getattr(self, "userName", None) or "nobody"
        kv = KVStore(sk)
        backup = state_get(kv, user, "noise_backup", name)
        if not isinstance(backup, dict) or not backup.get("edit"):
            raise ApiError("noise_no_backup", rule=name)
        keys = backup.get("changed") or list(copilot_noise.SAVED_SEARCH_FIELDS)
        params = {k: backup.get(k, "") for k in keys}
        rest.simpleRequest(backup["edit"], sessionKey=sk, method="POST", postargs=params, raiseAllErrors=True)
        state_delete(kv, user, "noise_backup", name)
        audit_record("noise_revert", user, rule=name)
        confInfo["result"].append("ok", "true")
        confInfo["result"].append("saved_search", name)

    def _upsert(self, session_key, name, params) -> bool:
        """Create the saved search, or update it if it already exists. Returns
        True when an existing search was updated."""
        try:
            create = dict(params)
            create["name"] = name
            rest.simpleRequest(_saved_url(), sessionKey=session_key, method="POST",
                               postargs=create, raiseAllErrors=True)
            return False
        except Exception as e:
            # Already exists -> update the entity (no name in the edit payload).
            if "already exists" in str(e).lower() or "409" in str(e):
                rest.simpleRequest(_saved_url(name), sessionKey=session_key, method="POST",
                                   postargs=params, raiseAllErrors=True)
                return True
            raise


if __name__ == "__main__":
    admin.init(CopilotDeployHandler, admin.CONTEXT_NONE)
