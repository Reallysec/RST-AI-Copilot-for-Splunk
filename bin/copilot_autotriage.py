# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Custom alert action: copilot_triage.

Wired to a saved search (Settings -> Alert actions -> "AI Triage (Copilot)"),
this runs the triggered alert rows through the same clustering + LLM rating as
the interactive Triage page, then writes the ranked clusters to the
copilot_triage_results KV collection (viewable in the Auto-Triage page) and the
audit trail. No manual paste — the SOC queue is triaged automatically.

Splunk invokes this as `copilot_triage_alert.py --execute` with a JSON payload
on stdin (session_key, configuration params, results_file, search_name, owner).
"""

import csv
import gzip
import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))


logger = logging.getLogger("copilot_triage_alert")

MAX_ALERTS = 2000
DEFAULT_MAX_CLUSTERS = 30


def _read_results(results_file: str) -> list:
    """Load the alert result rows from Splunk's gzipped CSV results file."""
    if not results_file or not os.path.isfile(results_file):
        return []
    rows = []
    try:
        with gzip.open(results_file, "rt", encoding="utf-8", newline="") as fh:
            for i, row in enumerate(csv.DictReader(fh)):
                if i >= MAX_ALERTS:
                    break
                # Drop Splunk internal __mv_* duplicate columns; keep real fields.
                rows.append({k: v for k, v in row.items()
                             if k and not k.startswith("__mv_") and v not in (None, "")})
    except Exception as e:
        logger.error("failed reading results_file: %s", e)
    return rows


def triage_alert_rows(session_key, search_name, owner, alerts, config=None):
    """Cluster + LLM-rate `alerts` rows and persist a run to copilot_triage_results.

    Shared by the alert action (execute) and the manual "run now" handler
    (copilot_triage_results_handler op=run_now). Returns the run summary dict.
    Caller owns license gating and row sourcing; no rows -> returns None (nothing saved).
    """
    config = config or {}
    if not alerts:
        logger.info("no result rows to triage for '%s'", search_name)
        return None

    group_by = [f.strip() for f in (config.get("group_by") or "").split(",") if f.strip()] or None
    try:
        max_clusters = int(config.get("max_clusters") or DEFAULT_MAX_CLUSTERS)
    except (TypeError, ValueError):
        max_clusters = DEFAULT_MAX_CLUSTERS

    from copilot_config import get_masking_mode, load_llm_config
    from copilot_masking import begin_vault, end_vault, resolve_mode, unresolved_mark
    from copilot_psdecode import PROMPT_NOTE
    from copilot_toolguard import ANALYST_SPL_NOTE
    from copilot_triage import build_llm_input, cluster_alerts, rank_clusters, rating_fields
    from alert_triage_core import TRIAGE_SYSTEM_PROMPT, build_triage_prompt
    from copilot_audit import record as audit_record
    import copilot_router
    import copilot_splcheck
    import copilot_triage_results

    mode = resolve_mode(get_masking_mode(session_key), request_mode=config.get("masking_mode"))
    clusters = cluster_alerts(alerts, group_by)
    scored = clusters[:max_clusters]

    cfg = load_llm_config(session_key)
    # Same as the triage handler: a request vault, so a value tokenised by its
    # field is masked everywhere else in the payload too (known-value pass) and
    # the saved run shows the real values the model only saw as placeholders.
    vault = begin_vault(mode)
    try:
        llm_input = build_llm_input(scored, mode)
        result, engine, usage = copilot_router.chat_json(
            session_key, TRIAGE_SYSTEM_PROMPT + PROMPT_NOTE + ANALYST_SPL_NOTE, build_triage_prompt(llm_input), cfg,
            max_tokens=4096, timeout_seconds=150, mask_mode=mode)
        if vault:
            result = vault.unmask_obj(result, unresolved_mark(cfg.get("response_language")))
    finally:
        end_vault()  # the alert action / run-now handler process is reused

    ratings = {}
    for r in (result.get("clusters") or []):
        cid = r.get("cluster_id")
        if cid:
            ratings[cid] = r
    merged = []
    for c in scored:
        r = ratings.get(c["cluster_id"], {})
        merged.append({
            "cluster_id": c["cluster_id"],
            "signature": c["signature"],
            "entity": c["entity"],
            "count": c["count"],
            **rating_fields(r),  # unrated: rated False, rank / intent None
            "samples": c["samples"],  # 下钻明细：≤3 条裁剪样本（随 run 持久化到 KV）
        })
    merged = rank_clusters(merged)
    copilot_splcheck.mark_clusters(merged, session_key, owner)  # advice SPL splunkd won't parse

    rated = sum(1 for c in merged if c["rated"])  # clusters the model actually rated
    total_alerts = sum(c["count"] for c in clusters)
    summary = {"total_alerts": total_alerts, "total_clusters": len(clusters), "engine": engine}
    copilot_triage_results.save_run(session_key, search_name, owner, merged, summary)
    audit_record("triage_alert", owner, engine=engine, usage=usage, model=cfg.get("model"),
                 masking_mode=mode, total_alerts=total_alerts, total_clusters=len(clusters),
                 scored_clusters=rated, search_name=search_name)
    logger.info("auto-triaged '%s': %d alerts -> %d clusters", search_name, total_alerts, len(clusters))
    return {**summary, "scored_clusters": rated, "search_name": search_name}


def execute(payload: dict) -> int:
    session_key = payload.get("session_key") or ""
    config = payload.get("configuration", {}) or {}
    search_name = payload.get("search_name", "") or ""
    owner = payload.get("owner", "") or "scheduler"

    if not session_key:
        logger.error("no session_key in payload")
        return 2
    # The action reads the LLM key and writes triage results with the system
    # key, so the search owner must hold the analyst tier themselves.
    from copilot_gate import CAP_WRITE, GateContext
    if CAP_WRITE not in GateContext(session_key, owner)._capabilities():
        logger.error("owner %s lacks %s — refusing auto-triage", owner, CAP_WRITE)
        return 4

    alerts = _read_results(payload.get("results_file"))
    triage_alert_rows(session_key, search_name, owner, alerts, config)
    return 0


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] != "--execute":
        sys.stderr.write("FATAL: copilot_triage_alert must be invoked with --execute\n")
        return 1
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except ValueError as e:
        sys.stderr.write(f"FATAL: bad payload json: {e}\n")
        return 1
    try:
        return execute(payload)
    except Exception as e:
        logger.exception("auto-triage failed")
        sys.stderr.write(f"ERROR: {e}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
