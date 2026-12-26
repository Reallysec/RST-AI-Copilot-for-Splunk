# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Real-time alert feed endpoint (the Elastic edition ``alerts_routes.py`` equivalent).
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_alerts.

GET op=list [limit severity rule since until before]  newest-first page
GET op=get id=<alert_id>                              one alert + raw
GET op=stats [rule since until]                       severity mix / top rules / timeline
GET op=enrichment id=<alert_id>                       asset/identity context (copilot_enrich)
GET op=ingest_status                                  index health + alert-action posture
GET op=notable_statuses                               ES review statuses for the write-back dialog
GET op=notable_states event_ids=<json list>           current ES status / disposition of notables
                                                      (a re-opened triage run, before write-back)
POST op=save index=<name>                             point the feed at another index (admin)
POST op=notable_update event_ids=<json list> [status urgency comment owner disposition skip_unchanged
                       allow_reopen origin analysis_id]
                                                      write a disposition back to ES notables (analyst);
                                                      skip_unchanged=1 leaves out ids ES already has in
                                                      that state (no repeat comment); ids ES has in an
                                                      end state are held back (reopen_ids) when the
                                                      target is not one, unless allow_reopen=1;
                                                      origin=archive + analysis_id go to the audit row only

No SSE (admin_external cannot stream) — the browser polls ``list``. No license
gate: reading notables costs no LLM; the AI actions on an alert (investigate /
explain / triage) go through their own gated handlers.
"""

import json
import logging
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin
import splunk.entity as entity
import splunk.rest as rest

import copilot_alerts
import copilot_base
from copilot_syskey import system_key
from copilot_api_errors import ApiError
import copilot_enrich
from copilot_kvstore import KVStore
from copilot_schema import oneshot
from ee_loader import load_ee

logger = logging.getLogger(__name__)

APP_NAME = "rst_splunk_ai_copilot"
_ARGS = ("op", "id", "limit", "severity", "rule", "since", "until", "before", "index",
         "event_ids", "status", "urgency", "comment", "owner", "disposition", "skip_unchanged",
         "allow_reopen", "origin", "analysis_id")

# What a write-back checks before it sends (ES installed, custom end statuses,
# the current-state searches) shares this many seconds, so the notable_update
# call starts by then (splunkd's web timeout is 30). A state read cut short is
# incomplete: nothing more is skipped as unchanged; a reopen is held back.
STATE_READ_TIMEOUT = copilot_alerts.STATE_READ_TIMEOUT
# ES default review statuses that end a notable (4 Resolved, 5 Closed).
_ES_APP_PATH = copilot_alerts.ES_APP_PATH


class CopilotAlertsHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for a in _ARGS:
            self.supportedArgs.addOptArg(a)

    def _arg(self, key, default=None):
        vals = self.callerArgs.data.get(key) if self.callerArgs and self.callerArgs.data else None
        v = vals[0] if vals else None
        return v.strip() if isinstance(v, str) and v.strip() else default

    def _alerts_conf(self, sk) -> dict:
        try:
            return dict(entity.getEntity("configs/conf-copilot", "alerts", namespace=APP_NAME,
                                         owner="nobody", sessionKey=sk))
        except Exception:
            return {}

    def _index(self, sk):
        return copilot_alerts.index_name(self._alerts_conf(sk))

    def _es_installed(self, sk, timeout=None) -> bool:
        """ES present = the notable_update endpoint exists. A test rig may point
        `[alerts] notable_update_url` at a stub, which counts as installed."""
        if copilot_alerts.notable_update_url(self._alerts_conf(sk)) != copilot_alerts.NOTABLE_UPDATE_PATH:
            return True
        return copilot_alerts.es_app_installed(sk, timeout=timeout)

    def _es_live(self, sk, index) -> bool:
        """Read ES's current status / urgency (copilot_alerts.ES_LIVE): only on the
        real notable index of a real ES — the stub override has no macros."""
        return index == copilot_alerts.DEFAULT_INDEX and copilot_alerts.es_app_installed(sk)

    # ------------------------------------------------------------------
    def handleList(self, confInfo):
        try:
            sk = self.getSessionKey()
            op = self._arg("op", "list")
            index = self._index(sk)
            if op == "list":
                self._list(sk, index, confInfo)
            elif op == "get":
                self._get(sk, index, confInfo)
            elif op == "stats":
                self._stats(sk, index, confInfo)
            elif op == "enrichment":
                self._enrichment(sk, index, confInfo)
            elif op == "ingest_status":
                self._ingest_status(sk, index, confInfo)
            elif op == "notable_statuses":
                self._notable_statuses(sk, confInfo)
            elif op == "notable_states":
                self._notable_states(sk, confInfo)
            else:
                raise admin.ArgValidationException(f"unknown op: {op}")
        except (admin.ArgValidationException, admin.AdminManagerException):
            raise
        except Exception:
            logger.exception("copilot_alerts error")
            raise ApiError("internal_error_logged")

    def _search(self, sk, spl, count=0):
        """oneshot that treats a missing index as empty (fresh box without ES)."""
        try:
            return oneshot(sk, spl, count=count)
        except Exception as e:  # noqa: BLE001
            msg = str(e).lower()
            if "does not exist" in msg or "unknown index" in msg or "no such index" in msg:
                return []
            raise

    def _list(self, sk, index, confInfo):
        try:
            limit = int(self._arg("limit", "50"))
        except (TypeError, ValueError):
            limit = 50
        rows = self._search(sk, copilot_alerts.list_spl(
            index, limit=limit, severity=self._arg("severity"), rule=self._arg("rule"),
            since=self._arg("since"), until=self._arg("until"), before=self._arg("before"),
            es_live=self._es_live(sk, index)),
            count=copilot_alerts.MAX_LIMIT)
        alerts = [copilot_alerts.row_to_alert(r, index) for r in rows]
        confInfo["result"].append("alerts", json.dumps(alerts, ensure_ascii=False))
        confInfo["result"].append("index", index)

    def _load_one(self, sk, index):
        alert_id = self._arg("id")
        if not alert_id:
            raise admin.ArgValidationException("id is required")
        rows = self._search(sk, copilot_alerts.get_spl(index, alert_id, self._es_live(sk, index)), count=1)
        if not rows:
            raise ApiError("alert_not_found", id=alert_id)
        return copilot_alerts.row_to_detail(rows[0], index)

    def _get(self, sk, index, confInfo):
        confInfo["result"].append("alert", json.dumps(self._load_one(sk, index), ensure_ascii=False))

    def _stats(self, sk, index, confInfo):
        since, until = self._arg("since"), self._arg("until")
        rows = self._search(sk, copilot_alerts.stats_spl(
            index, rule=self._arg("rule"), since=since, until=until, es_live=self._es_live(sk, index)))
        stats = copilot_alerts.fold_stats(rows, since=since, until=until)
        for k, v in stats.items():
            confInfo["result"].append(k, json.dumps(v, ensure_ascii=False) if isinstance(v, list) else str(v))

    def _enrichment(self, sk, index, confInfo):
        detail = self._load_one(sk, index)
        try:
            ctx = copilot_enrich.resolve(detail.get("raw") or detail, sk, KVStore(sk))
        except Exception:  # noqa: BLE001 — 富化失败不是告警的错
            logger.exception("copilot_alerts enrichment failed")
            ctx = None
        confInfo["result"].append("enrichment", json.dumps(ctx, ensure_ascii=False) if ctx else "")

    def _notable_statuses(self, sk, confInfo):
        """ES's own notable review statuses (custom ones included) for the
        write-back dialog; the five defaults when ES / the endpoint isn't there."""
        statuses = []
        try:
            _r, content = rest.simpleRequest(copilot_alerts.REVIEW_STATUSES_PATH, sessionKey=sk,
                                             method="GET", raiseAllErrors=True)
            statuses = copilot_alerts.parse_review_statuses(content)
        except Exception:  # noqa: BLE001 — no ES / no access → defaults
            logger.info("reviewstatuses unavailable; using ES defaults", exc_info=True)
        confInfo["result"].append("fallback", "false" if statuses else "true")
        confInfo["result"].append("statuses", json.dumps(
            statuses or copilot_alerts.DEFAULT_REVIEW_STATUSES, ensure_ascii=False))

    def _notable_states(self, sk, confInfo):
        """Current ES state of up to MAX_NOTABLE_BATCH notables, for a triage run
        opened again later. Only on a real ES (the stub has no macros): `es`
        says whether states were read at all."""
        raw = self._arg("event_ids", "[]")
        try:
            ids = json.loads(raw) if raw.startswith("[") else raw.split(",")
            ids = [str(i).strip() for i in ids if str(i).strip()]
        except (ValueError, TypeError) as e:
            raise admin.ArgValidationException(str(e))
        if not ids or len(ids) > copilot_alerts.MAX_NOTABLE_BATCH:
            raise admin.ArgValidationException(f"1..{copilot_alerts.MAX_NOTABLE_BATCH} event_ids")
        if any("`" in i for i in ids):
            raise admin.ArgValidationException("event_ids must not contain a backtick")
        live = (copilot_alerts.notable_update_url(self._alerts_conf(sk)) == copilot_alerts.NOTABLE_UPDATE_PATH
                and copilot_alerts.es_app_installed(sk))
        rows = self._read_states(sk, ids)[0] if live else []
        confInfo["result"].append("es", "true" if live else "false")
        confInfo["result"].append("states", json.dumps([copilot_alerts.row_to_state(r) for r in rows],
                                                       ensure_ascii=False))

    def _ingest_status(self, sk, index, confInfo):
        """the Elastic edition ``ingest.status()`` shape + what replaces its two sources here:
        the notable index (poll) and the app's alert action (push)."""
        last_ts, count_24h, exists = None, 0, False
        try:
            rows = oneshot(sk, f'| tstats count max(_time) as last where index="{index}" earliest=-24h', count=1)
            if rows:
                exists = True
                count_24h = int(float(rows[0].get("count") or 0))
                if rows[0].get("last"):
                    last_ts = copilot_alerts._iso(rows[0]["last"])
        except Exception:  # noqa: BLE001 — index missing → not configured
            exists = False
        actions = 0
        try:
            _r, content = rest.simpleRequest(
                "/servicesNS/-/-/saved/searches?output_mode=json&count=0"
                "&search=action.copilot_autotriage%3D1",
                sessionKey=sk, method="GET", raiseAllErrors=True)
            actions = len(json.loads(content).get("entry") or [])
        except Exception:  # noqa: BLE001
            pass
        out = {
            "index": index,
            "interval": 0,
            "enabled": exists,
            "es_installed": self._es_installed(sk),
            # notable_update points at a test stub, not ES: any id format goes through.
            "notable_stub": copilot_alerts.notable_update_url(self._alerts_conf(sk)) != copilot_alerts.NOTABLE_UPDATE_PATH,
            "whitelisted": True,
            "webhook_enabled": actions > 0,
            "alert_action_rules": actions,
            "cursor_ts": last_ts,
            "count_24h": count_24h,
            "checked_at": copilot_alerts._iso(time.time()),
        }
        for k, v in out.items():
            confInfo["result"].append(k, "" if v is None else str(v).lower() if isinstance(v, bool) else str(v))

    # ------------------------------------------------------------------
    def handleCreate(self, confInfo):
        try:
            op = self._arg("op", "save")
            # restmap has no capability.write for this endpoint: save is admin,
            # notable_update is any analyst (viewer still can't).
            self._gate_op(op, admin=("save",), write=("notable_update",))
            if op == "notable_update":
                return self._notable_update(confInfo)
            if op != "save":
                raise admin.ArgValidationException(f"unknown op: {op}")
            index = self._arg("index", "")
            if any(ch in index for ch in ' "|\\'):
                raise admin.ArgValidationException("index 名不合法")
            sk = self.getSessionKey()
            rest.simpleRequest(
                f"/servicesNS/nobody/{APP_NAME}/configs/conf-copilot/alerts",
                sessionKey=system_key(sk), method="POST", postargs={"index": index}, raiseAllErrors=True)
            confInfo["result"].append("index", copilot_alerts.index_name({"index": index}))
        except (admin.ArgValidationException, admin.AdminManagerException):
            raise
        except Exception as e:  # noqa: BLE001
            if "404" in str(e):  # stanza not there yet — create it
                rest.simpleRequest(
                    f"/servicesNS/nobody/{APP_NAME}/configs/conf-copilot",
                    sessionKey=system_key(self.getSessionKey()), method="POST",
                    postargs={"name": "alerts", "index": self._arg("index", "")}, raiseAllErrors=True)
                confInfo["result"].append("index", copilot_alerts.index_name({"index": self._arg("index", "")}))
                return
            logger.exception("copilot_alerts save error")
            raise ApiError("internal_error_logged")

    def _notable_update(self, confInfo):
        """ES write-back (Enterprise, ee/es_writeback.py). Without ee/ the gate
        raises feature_sealed."""
        self._require_feature('es_incident_writeback')
        return load_ee("es_writeback", self).update(self, confInfo)

    def _read_states(self, sk, ids, deadline=None) -> tuple[list[dict], bool]:
        """(rows, complete) of copilot_alerts.notable_state_spls. All searches
        share one deadline (the request's, else STATE_READ_TIMEOUT from now),
        the later ones get what is left; a failed or timed-out search makes the
        read incomplete."""
        rows, complete = [], True
        deadline = deadline or time.monotonic() + STATE_READ_TIMEOUT
        for spl in copilot_alerts.notable_state_spls(ids):
            left = deadline - time.monotonic()
            if left < 1:
                complete = False
                break
            try:
                rows += oneshot(sk, spl, count=len(ids), timeout=left)
            except Exception:  # noqa: BLE001
                complete = False
                logger.warning("notable current-state read failed; treating as unknown", exc_info=True)
        return rows, complete


if __name__ == "__main__":
    admin.init(CopilotAlertsHandler, admin.CONTEXT_NONE)
