# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Batch alert triage handler. Accepts a JSON array of alerts, clusters them,
asks the LLM to rate/rank each cluster, and returns the clusters (joined with
cluster metadata) sorted by priority_rank.
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_triage."""

import json
import logging
import os
import sys
import time
import uuid

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_bootstrap
import copilot_base
import copilot_alerts
import copilot_analysis
import copilot_enrich
import copilot_psdecode
import copilot_router
import copilot_splcheck
from copilot_api_errors import ApiError
from copilot_audit import record as audit_record
from copilot_config import agentic_tools_enabled, get_masking_mode, load_llm_config
from copilot_kvstore import KVStore
from copilot_llm import LLMError
from copilot_masking import begin_vault, end_vault, resolve_mode, unresolved_mark
from copilot_prompts import resolve_language, with_language
from alert_triage_core import TRIAGE_SYSTEM_PROMPT, build_triage_prompt
from copilot_schema import oneshot
from copilot_toolguard import ANALYST_SPL_NOTE
from copilot_triage import build_llm_input, cluster_alerts, rank_clusters, rating_fields

logger = logging.getLogger(__name__)

# Enabled only on the agentic engine: let the Agent check a cluster's real
# history/impact before rating it.
TOOL_ADDENDUM = """

你有以下只读工具可用（按需,数据已自动脱敏）：
- run_spl(spl) — 查某 cluster 主体（IP/账号/主机）的真实历史与影响面
- get_fields(index, sourcetype) / list_indexes() / list_sourcetypes(index) — 摸字段/数据源

对**高危**或**拿不准是否误报**的 cluster,可用 run_spl 查该主体近况辅助定级与 FP 判定
(如该 src_ip 是否有成功登录、是否只命中扫描器特征、该账号是否在职时段活动)。
**务必控制工具调用次数**(只查少数最关键的 cluster,别逐个查,否则太慢)。完成后只输出系统提示要求的 JSON 对象。"""

MAX_ALERTS_LEN = 60000
MAX_CLUSTERS = 30
MAX_ALERTS = 100
# Splunk 事件里塞满内部字段（_bkt/_si/_serial/_indextime…），进聚类前剥掉——它们
# 既不是 signature 也不是 entity，还会把样本字段数顶到 SAMPLE_FIELD_CAP。
_INTERNAL_FIELDS = ("_bkt", "_si", "_serial", "_sourcetype", "_indextime", "_subsecond",
                    "_kv", "_eventtype_color", "linecount", "splunk_server", "splunk_server_group")


def _spl_str(v: str) -> str:
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _strip_internal(row: dict) -> dict:
    return {k: v for k, v in row.items() if k not in _INTERNAL_FIELDS}


class CopilotTriageHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for arg in ("alerts", "group_by", "masking_mode", "lang", "op", "index", "query",
                    "window_minutes", "max_alerts", "max_clusters_to_llm", "cluster", "from_result", "result_spl"):
            self.supportedArgs.addOptArg(arg)

    def _arg(self, name, default=None):
        return (self.callerArgs.data.get(name, [default]) or [default])[0] or default

    def _int_arg(self, name, default, lo, hi):
        try:
            return max(lo, min(int(self._arg(name, default)), hi))
        except (TypeError, ValueError):
            return default

    def _fetch_alerts(self, sk, index, query, window_minutes, max_alerts):
        """Elastic 版的「从索引拉」模式：`index` + 可选 SPL 过滤片段 + 时间窗，取最新
        max_alerts 条整事件。`query` 是 SPL 的 search 片段（如 `severity=high`），
        不是 ES 的 JSON。索引不存在按空处理（新装机没 ES）。"""
        spl = f"search index={_spl_str(index)} earliest=-{window_minutes}m latest=now"
        if query:
            spl += f" {query}"
        # ES 8 notable 没有 event_id：趁 _strip_internal 剥掉 _bkt 之前按 ES 的式子现算，
        # 否则分诊 id 退回 _cd，回写 ES 被 400。非 notable 索引不动（照旧走 _cd）。
        spl += (' | eval event_id=coalesce(event_id, source_event_id, '
                f'if(index="notable", {copilot_alerts.NOTABLE_COMPUTED_ID}, null()))')
        spl += f" | head {max_alerts}"
        if index == copilot_alerts.DEFAULT_INDEX and copilot_alerts.es_app_installed(sk):
            spl += " " + copilot_alerts.ES_LIVE.strip()  # current urgency / status, as Incident Review
        # A non-ES summary/alert index carries signature/src/user as search-time KV
        # only. A oneshot job returns just the fields the SPL names, whatever the
        # search mode (measured on 10.4.1: verbose + rf=* still gave 0/8), so every
        # alert clustered as (sourcetype, host). `fields *` names them all; `head`
        # above bounds the cost.
        spl += " | fields *"
        try:
            rows = oneshot(sk, spl, count=max_alerts)
        except Exception as e:  # noqa: BLE001
            if "not exist" in str(e).lower() or "unknown index" in str(e).lower():
                return []
            raise admin.AdminManagerException(f"search_failed: {e}")
        return [_strip_internal(r) for r in rows if isinstance(r, dict)]

    def _escalate(self, confInfo):
        """op=escalate：把一个簇推到对外通道（Elastic 版 /api/triage/escalate）。无 LLM。"""
        import hashlib
        import copilot_notify

        raw = self._arg("cluster", "")
        try:
            c = json.loads(raw) if raw else None
        except (TypeError, ValueError) as e:
            raise admin.ArgValidationException(f"cluster must be JSON: {e}")
        if not isinstance(c, dict):
            raise admin.ArgValidationException("cluster is required")
        card = {
            "rule_name": c.get("rule_id") or c.get("signature") or "分诊升级",
            "severity": c.get("severity") or "info",
            "attack_intent": c.get("attack_intent") or "",
            "entity_field": c.get("subject_field") or c.get("entity_field"),
            "entity": c.get("subject_value") or c.get("entity"),
            "count": c.get("count"),
            "recommendation": c.get("recommendation") or "",
        }
        ref = "triage-" + hashlib.sha1(
            (str(c.get("cluster_id")) + str(card["rule_name"]) + str(card["entity"])).encode("utf-8")).hexdigest()[:16]
        sk = self.getSessionKey()
        n = copilot_notify.dispatch_alert(KVStore(sk), sk, card, ref)
        audit_record("triage_escalate", getattr(self, "userName", None), dispatched=n,
                     severity=card["severity"])
        confInfo["result"].append("dispatched", str(n))

    def handleList(self, confInfo):
        confInfo["result"].append("status", "ready")
        confInfo["result"].append("endpoint", "POST alerts=<json array>")

    def handleCreate(self, confInfo):
        try:
            self._require_capability(copilot_base.CAP_WRITE)
            if self._arg("op") == "escalate":
                return self._escalate(confInfo)
            self._enforce_rate_limit()
            sk = self.getSessionKey()
            max_alerts = self._int_arg("max_alerts", MAX_ALERTS, 1, MAX_ALERTS)
            max_clusters = self._int_arg("max_clusters_to_llm", MAX_CLUSTERS, 1, MAX_CLUSTERS)
            raw = self._arg("alerts")
            if raw and raw.strip():
                if len(raw) > MAX_ALERTS_LEN:
                    raise admin.ArgValidationException(f"alerts exceeds {MAX_ALERTS_LEN} chars")
                try:
                    alerts = json.loads(raw)
                except (TypeError, ValueError) as e:
                    raise admin.ArgValidationException(f"alerts must be a JSON array: {e}")
                if not isinstance(alerts, list) or not alerts:
                    raise admin.ArgValidationException("alerts must be a non-empty JSON array")
                if len(alerts) > max_alerts:
                    raise admin.ArgValidationException(f"too_many_alerts: {len(alerts)} > {max_alerts}")
            else:
                index = self._arg("index")
                if not index:
                    raise admin.ArgValidationException("alerts_or_index_required")
                alerts = self._fetch_alerts(sk, index, (self._arg("query") or "").strip(),
                                            self._int_arg("window_minutes", 60, 1, 7 * 24 * 60), max_alerts)

            group_by_raw = self._arg("group_by")
            group_by = [f.strip() for f in group_by_raw.split(",") if f.strip()] if group_by_raw else None

            clusters = cluster_alerts(alerts, group_by)
            # 大簇先打分：截断时丢的是零星的小簇（Elastic 版同规则）。
            clusters.sort(key=lambda c: c["count"], reverse=True)
            truncated = len(clusters) > max_clusters
            scored_clusters = clusters[:max_clusters]
            skipped = [{"cluster_id": c["cluster_id"], "count": c["count"], "reason": "over_max_clusters"}
                       for c in clusters[max_clusters:]]

            if not scored_clusters:
                for k, v in (("clusters", "[]"), ("total_alerts", "0"), ("total_clusters", "0"),
                             ("scored_clusters", "0"), ("truncated", "false"), ("sampled_alerts", "0")):
                    confInfo["result"].append(k, v)
                return
            req_mode = (self.callerArgs.data.get("masking_mode", [None]) or [None])[0]
            mode = resolve_mode(get_masking_mode(sk), request_mode=req_mode)
            # cloud/private: numbered placeholders the tools can restore (copilot_masking.Vault)
            vault = begin_vault(mode)

            # Trim the cluster payload sent to the LLM — it only needs the
            # rating-relevant fields, not full sample dicts beyond a couple.
            # Mask sensitive values before they leave the instance; the cluster
            # meta shown to the analyst (below) stays unmasked.
            # Trusted asset context per cluster (egress-gated inside asset_context_block:
            # non-None only in private/airgapped). Resolves the cluster's real entity
            # from its unmasked sample -> business criticality/owner for prioritization.
            kv = KVStore(sk)
            # Alerts handed over from a chat result are rows in clear: mask them by
            # the turn's SPL provenance (None = no SPL, fail closed).
            result_spl = (self._arg("result_spl") or None) if self._arg("from_result") else False
            llm_input = build_llm_input(
                scored_clusters, mode, result_spl=result_spl,
                asset=lambda c: copilot_enrich.asset_context_block(c["samples"][0], sk, kv, mode) if c["samples"] else None)

            cfg = load_llm_config(sk)
            tools_on = copilot_bootstrap.agentic_available() and agentic_tools_enabled("triage")
            system_prompt = TRIAGE_SYSTEM_PROMPT + TOOL_ADDENDUM if tools_on else TRIAGE_SYSTEM_PROMPT
            lang = resolve_language(cfg.get("response_language"), (self.callerArgs.data.get("lang", [None]) or [None])[0])
            system_prompt = with_language(system_prompt + copilot_psdecode.PROMPT_NOTE + ANALYST_SPL_NOTE, lang)
            t0 = time.time()
            try:
                result, engine, usage = copilot_router.chat_json(sk, system_prompt,
                                                          build_triage_prompt(llm_input), cfg,
                                                          max_tokens=4096, timeout_seconds=150,
                                                          tools=tools_on, mask_mode=mode,
                                                          user_name=getattr(self, "userName", None))
            except LLMError as e:
                logger.error("copilot_triage LLM error: %s", e)
                audit_record("triage", getattr(self, "userName", None), model=cfg.get("model"),
                             masking_mode=mode, total_alerts=sum(c["count"] for c in clusters),
                             total_clusters=len(clusters), latency_ms=int((time.time() - t0) * 1000),
                             refused=True, error=str(e)[:200])
                raise admin.AdminManagerException(f"llm_error: {e}")

            if vault:  # the analyst's own UI/archive shows real values, never the LLM
                result = vault.unmask_obj(result, unresolved_mark(lang))
            ratings = {}
            for r in (result.get("clusters") or []):
                cid = r.get("cluster_id")
                if cid:
                    ratings[cid] = r

            merged = []
            for c in scored_clusters:
                r = ratings.get(c["cluster_id"], {})
                merged.append({
                    "cluster_id": c["cluster_id"],
                    "signature_field": c["signature_field"],
                    "signature": c["signature"],
                    "entity_field": c["entity_field"],
                    "entity": c["entity"],
                    # Elastic 版簇表的字段名（前端页面照搬，少改一层）。
                    "rule_id": c["signature"],
                    "subject_field": c["entity_field"],
                    "subject_value": c["entity"],
                    "alert_ids": c.get("alert_ids") or [],
                    "first_seen": c.get("first_seen"),
                    "last_seen": c.get("last_seen"),
                    "count": c["count"],
                    # The model can drop a cluster from its answer: rated=False,
                    # rank / intent None (not rank-999 / "unknown" placeholders).
                    **rating_fields(r),
                    # 下钻明细：≤3 条裁剪样本告警（本地分析师看自己的数据，不脱敏——
                    # 脱敏只为 LLM 出站；signature/entity 元数据同样明文展示）。
                    "samples": c["samples"],
                })
            merged = rank_clusters(merged)
            copilot_splcheck.mark_clusters(merged, sk, getattr(self, "userName", None))  # advice SPL splunkd won't parse
            unrated = [c for c in merged if not c["rated"]]
            skipped += [{"cluster_id": c["cluster_id"], "count": c["count"], "reason": "not_rated"} for c in unrated]
            rated_count = len(merged) - len(unrated)

            confInfo["result"].append("clusters", json.dumps(merged, ensure_ascii=False))
            run_id = None
            doc = {"clusters": merged, "total_clusters": len(clusters)}
            if self._arg("window_minutes"):  # an investigation from the reopened run uses it again
                doc["window_minutes"] = self._int_arg("window_minutes", 60, 1, 7 * 24 * 60)
            try:  # best-effort archive
                run_id = copilot_analysis.record(KVStore(sk), "triage", doc,
                                                 owner=getattr(self, "userName", None), masking_mode=mode)
            except Exception:
                pass
            # cluster_id is c1…cN again on every run, so the page keys dispositions
            # by run: the archive record id when there is one (an archived run can
            # find its marks again), else a fresh id.
            confInfo["result"].append("run_id", run_id or uuid.uuid4().hex)
            confInfo["result"].append("total_alerts", str(sum(c["count"] for c in clusters)))
            confInfo["result"].append("sampled_alerts", str(len(alerts)))
            confInfo["result"].append("total_clusters", str(len(clusters)))
            confInfo["result"].append("scored_clusters", str(rated_count))
            confInfo["result"].append("truncated", "true" if truncated else "false")
            confInfo["result"].append("skipped_clusters", json.dumps(skipped))
            audit_record("triage", getattr(self, "userName", None), engine=engine, usage=usage, model=cfg.get("model"),
                         masking_mode=mode, total_alerts=sum(c["count"] for c in clusters),
                         total_clusters=len(clusters), scored_clusters=rated_count,
                         latency_ms=int((time.time() - t0) * 1000),
                         tools=(engine == "agentic" and tools_on))

        except admin.ArgValidationException:
            raise
        except admin.AdminManagerException:
            raise
        except Exception:
            logger.exception("copilot_triage unexpected error")
            raise ApiError("internal_error_logged")
        finally:
            end_vault()  # pooled handler processes are reused across requests


if __name__ == "__main__":
    admin.init(CopilotTriageHandler, admin.CONTEXT_NONE)
