# RST AI Copilot for Splunk®

An **integrated Splunk app** that adds an AI SOC copilot to Splunk: NL→SPL, alert
triage, investigation, detection authoring, asset/identity enrichment, scheduled
ops reports, multi-channel notifications (Feishu / DingTalk / WeCom / Teams /
Slack / email / webhook), and a CIS-style compliance baseline. It runs
entirely inside Splunk — native REST handlers, KV store, SPL, a scripted-input
scheduler, Splunk RBAC, and a React SPA served from the app. It is **not** a
standalone sidecar; there is no required data egress out of Splunk (airgapped
deployments are supported).

> Design rationale for staying in-Splunk (vs. a FastAPI sidecar) and the
> multi-provider router boundary: see `docs/operations.md` and the project notes.

---

## Architecture at a glance

| Layer | What |
|-------|------|
| REST handlers | `bin/copilot_*_handler.py`, registered in `default/restmap.conf` + `default/web.conf` (`admin/<name>`). Base class `copilot_base.CopilotBaseHandler`. |
| Persistence | Splunk **KV store** collections, all prefixed `copilot_` (`default/collections.conf`). Secrets go to `storage/passwords`, never KV. |
| Scheduler | One scripted input `bin/copilot_tick.py` (`default/inputs.conf`, `interval=300`, `passAuth=splunk-system-user`). Jobs registered in `TICK_JOBS`; SHC-deduped via KV `_key` claims. |
| Search | SPL / `tstats` over CIM datamodels via `copilot_schema.oneshot(sk, spl, count)`. |
| Frontend | React 19 + Vite SPA (`frontend/`), built to `appserver/static/copilot_ui/`, mounted in Splunk nav (`copilot.xml`). HashRouter, Chinese i18n dicts, single `lib/api.ts` client. |

### Permission model

- **Reads are open** (app RBAC governs who can see the views/endpoints).
- **Writes require `capability.write=copilot_admin`**, enforced per handler in
  `restmap.conf`. Every admin POST from the SPA sends a `name=<handler>` form
  field (framework-consumed) in addition to its op.

---

## Capability / endpoint map

| Capability | Endpoint (`admin/…`) | KV collection(s) | Tick job |
|-----------|----------------------|------------------|----------|
| NL→SPL, multi-turn | `copilot_*` core | `copilot_conversations` | — |
| Knowledge base (RAG) | core | `copilot_kb` | — |
| Alert triage | core | `copilot_triage_results` | — |
| Investigation | core | — | — |
| Detection authoring | core (license-gated) | — | — |
| Asset / identity enrichment | `copilot_enrich` | `copilot_assets`, `copilot_identities` | — |
| Scheduled ops reports | `copilot_reports` | `copilot_reports` | `reports` |
| Notifications + outbox | `copilot_notify`, `copilot_channels` | `copilot_notify_config`, `copilot_notify_deliveries`, `copilot_notify_leases` | `outbox` |
| Incident report render | `copilot_incident` | — | — |
| Analysis archive | `copilot_analysis` | `copilot_analysis` | `analysis_ttl` |
| Multi-provider LLM failover | `settings` | `copilot_llm_health` | `llm_health` |
| Compliance baseline (CIS/EOL) | `copilot_baseline` | `copilot_baseline_rules`, `copilot_baseline_results`, `copilot_baseline_runs`, `copilot_eol_catalog` | `baseline` (off by default) |
| Settings hub (LLM / providers / embeddings) | `settings` | — | — |

---

## Deployment

### 1. Pick a package (agentic tool-calling is optional)

The app ships in three build modes; the difference is only whether the heavy
agentic stack (`splunklib.ai` + langchain) is vendored:

- **fallback-only** (`build_spl.ps1`, no `-Vendor`, ~530 KB) — pure Python, for
  on-prem Splunk Enterprise installs (incl. Windows / ARM). Agentic tools are disabled; core AI still
  works via the OpenAI-compatible router. **Splunk Cloud is not supported yet:**
  the in-app online update (download `.spl`, extract, restart) would not pass
  Cloud vetting, and there is no Cloud build variant.
- **self-contained vendored** (`-Vendor`, ~118 MB, **Linux x86_64 only**) — for **on-prem** installs
  where you want in-app agentic tool calling. Does **not** pass Cloud vetting
  (bundled binaries + a py3.9 vetting parser vs. py3.13 vendored libs).
- **host-side vendored** — install fallback-only, then run `vendor_agentic.sh`
  on the Splunk host to add the stack in place.

> `-Vendor` must be built on **Linux/CI/the Splunk container**, not Windows
> (a `pywin32` env-marker resolves wrong when pip cross-downloads on Windows).

### 2. Install & configure

1. Install the `.spl` (Apps → Install app from file, or `$SPLUNK_HOME/etc/apps/`), then restart.
2. Configure the primary LLM in `copilot.conf [llm]` (`base_url` +
   `model`; the API key goes to `storage/passwords copilot_llm_api_key`, set via
   the Settings page, **never** committed). Any OpenAI-compatible endpoint works
   (OpenAI / DeepSeek / Volcengine Ark / vLLM / Ollama).
3. (Optional) Add failover providers as `[llm_provider:<id>]` stanzas + the
   Settings "故障转移 Provider" card.
4. For the compliance baseline, ensure the **CIM datamodels are accelerated**
   (`Endpoint`, `Compute_Inventory` via `Splunk_SA_CIM`) — the CIS rules run
   `| tstats from datamodel=…`. See `docs/baseline-rules-authoring.md`.
5. The tick scheduler starts automatically (scripted input). Baseline scheduling
   is **off by default** (`copilot.conf [baseline] schedule_enabled=0`); run it
   on demand from the Baseline page or enable the flag.

### 3. Key `copilot.conf` stanzas

| Stanza | Purpose |
|--------|---------|
| `[llm]` | Primary provider (base_url/model/gen params). |
| `[llm_provider:<id>]` | Failover providers (base_url/model/priority/enabled). |
| `[agentic]` | `tools_enabled` master + per-feature `tools_{triage,nl2spl,investigate,explain,detection}`; `reflect_enabled`/`planner_enabled` (default 0). |
| `[threat_intel]` | Egress-gated TI lookup (default off; SSRF host allowlist; cloud egress opt-in only). |
| `[baseline]` | `schedule_enabled` (default 0). |
| `[reports]` | `language` = `zh` \| `en` for scheduled report archives (default `zh`; manual reports follow the UI language). |
| `[limits]` | `agentic_index_whitelist` (CSV; empty = unrestricted). |
| `[investigate]` | `auto_context` (default 1): before an investigation the app looks up the alert entity's logs (±30 min), earlier investigations and knowledge-base passages. |

---

## Further reading

- **`docs/baseline-rules-authoring.md`** — how to author compliance rules
  (collect SPL, coverage probes, the three operators, CIM acceleration pitfalls).
- **`docs/operations.md`** — tick scheduler, KV collections, notification outbox
  lifecycle, EOL catalog sync, SHC concurrency, troubleshooting.

---

Splunk® is a registered trademark of Splunk LLC (a Cisco company) in the United States and other countries. RST AI Copilot for Splunk is a third-party app and is not affiliated with, sponsored by, or endorsed by Splunk LLC or Cisco.
