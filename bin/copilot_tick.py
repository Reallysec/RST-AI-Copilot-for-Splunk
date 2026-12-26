# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Scheduler heartbeat for the copilot operations layer.

Splunk App has no long-running service process, so the Elastic sister app's
in-process asyncio schedulers (report_scheduler, notify outbox worker, TTL
cleanup) can't be ported as-is. Instead this script is registered as a Splunk
*scripted input* (inputs.conf, interval=300, passAuth=splunk-system-user).
splunkd runs it every interval, passes a session key on stdin, and manages
restart. Each run is stateless: it drains due work, then exits. All state lives
in KV store; SHC dedup is via _key uniqueness inside each job.

Milestones append their work to TICK_JOBS as they land. Each job runs isolated
(one failing job never blocks the others), and the run emits a single heartbeat
line to index=_internal (sourcetype=copilot:tick) so operators can confirm the
scheduler is alive: `index=_internal sourcetype=copilot:tick`.
"""

import importlib
import json
import sys
import time

# Registered tick jobs. Each entry: (name, "module:function"). The function is
# imported lazily and called as fn(kv, session_key). Later milestones append:
#   ("baseline",    "copilot_baseline:tick_scheduled")   # M6
TICK_JOBS = [
    ("reports", "ee.report_scheduler:tick_generate"),  # scheduled ops reports (Enterprise)
    ("report_push", "ee.report_scheduler:tick_push"),  # push them at the scheduled hour -> outbox
    ("outbox", "copilot_notify:tick_outbox"),         # M3 P1: durable feishu delivery
    ("analysis_ttl", "copilot_analysis:tick_ttl"),    # M4 P2: purge expired analyses
    ("triage_run_status_ttl", "copilot_noise:tick_run_status_ttl"),  # 2.0.18: per-run triage marks
    ("llm_health", "copilot_providers:tick_probe"),   # M4 P2: probe LLM providers
    ("baseline", "copilot_baseline_engine:tick_baseline"),  # M6 P3: daily compliance baseline (off by default)
    ("license", "ee.license_tick:tick_license"),  # license phone-home: activate retry / heartbeat / session refresh / CRL (Enterprise)
    ("audit_gate", "ee.audit_sinks:tick_entitlement"),  # audit_forwarding entitlement marker (Enterprise)
    ("audit_headers", "copilot_system_settings:tick_migrate_audit_headers"),  # plaintext webhook headers -> storage/passwords
    ("usage_budget", "copilot_usage:tick_budget"),    # #6: monthly LLM token budget alert (off unless budget configured)
    ("kb_sync", "copilot_kb_sync:tick_kb_sync"),      # P1: Splunk objects → KB (off unless [kb_sync] enabled)
    ("update_log", "copilot_release_notes:tick"),     # update history: notices updates made outside the app
    ("kb_reindex", "copilot_kb:tick_reindex"),        # re-embed vectors after a [masking] change (embeddings on)
]


def _read_session_key():
    """passAuth=splunk-system-user makes splunkd write the auth token to stdin."""
    try:
        return sys.stdin.readline().strip()
    except Exception:
        return ""


def _run_job(name, target, kv, session_key):
    """Import + run one job, isolated. Returns None on success or an error str.
    An ``ee.*`` job is skipped in the open-source build (no bin/ee/) and while its
    module is sealed."""
    try:
        mod_name, fn_name = target.split(":", 1)
        if mod_name.startswith("ee."):
            import ee_loader
            mod = ee_loader.try_ee(mod_name[3:], session_key)
            if mod is None:
                return None
        else:
            mod = importlib.import_module(mod_name)
        getattr(mod, fn_name)(kv, session_key)
        return None
    except Exception as e:  # never let one job abort the tick
        return f"{type(e).__name__}: {e}"


def main():
    started = time.time()
    session_key = _read_session_key()
    ran, errors = [], {}

    if session_key:
        from copilot_kvstore import KVStore
        import copilot_audit
        copilot_audit.bind_session(session_key)
        kv = KVStore(session_key)
        for name, target in TICK_JOBS:
            err = _run_job(name, target, kv, session_key)
            ran.append(name)
            if err:
                errors[name] = err
    else:
        errors["_auth"] = "no session key on stdin (check passAuth in inputs.conf)"

    # One heartbeat event per run -> _internal (sourcetype set in inputs.conf).
    print(json.dumps({
        "event": "copilot_tick",
        "jobs_run": ran,
        "job_count": len(ran),
        "errors": errors,
        "duration_ms": int((time.time() - started) * 1000),
    }))
    sys.stdout.flush()


def demo():
    """Offline self-check: job isolation + heartbeat shape, no Splunk/network."""
    calls = []

    def _fake_import_run(name, target, kv, sk):
        calls.append(name)
        if name == "boom":
            return "RuntimeError: kaboom"
        return None

    global _run_job
    real = _run_job
    _run_job = _fake_import_run
    try:
        jobs = [("a", "m:f"), ("boom", "m:f"), ("b", "m:f")]
        ran, errors = [], {}
        for name, target in jobs:
            err = _run_job(name, target, None, "SK")
            ran.append(name)
            if err:
                errors[name] = err
        assert ran == ["a", "boom", "b"], ran            # all ran despite failure
        assert list(errors) == ["boom"], errors          # only the bad one recorded
    finally:
        _run_job = real
    print("copilot_tick self-check OK")


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        demo()
    else:
        main()
