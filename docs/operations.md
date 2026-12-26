# Operations & troubleshooting

Runtime model for operators: how the scheduler ticks, what each KV collection is
for, how the notification outbox behaves under a search-head cluster, and the
common gotchas.

---

## Tick scheduler

One scripted input (`bin/copilot_tick.py`, `inputs.conf`, `interval=300`,
`passAuth=splunk-system-user`) drives all periodic work. Jobs are registered in
`TICK_JOBS`:

| Job | Entry | Purpose |
|-----|-------|---------|
| `reports` | `copilot_reports:tick_reports` | Fire scheduled ops reports on calendar boundaries (language: `copilot.conf [reports] language`, default `zh`). |
| `outbox` | `copilot_notify:tick_outbox` | Deliver queued notifications on every channel (retrying). |
| `analysis_ttl` | `copilot_analysis:tick_ttl` | Purge analysis records past their 30-day TTL. |
| `llm_health` | `copilot_providers:tick_probe` | Probe failover LLM providers, update health. |
| `baseline` | `copilot_baseline_engine:tick_baseline` | Daily compliance run — **off by default** (`copilot.conf [baseline] schedule_enabled=0`). |

Each job runs isolated (one failing job never blocks the others) and emits a
heartbeat to `_internal`. Under a **search-head cluster**, every member ticks;
jobs are deduped by KV `_key` claims (see below) so work isn't doubled.

---

## KV collections

All KV collections are prefixed `copilot_` (`default/collections.conf`).
Signing secrets and the SMTP password never live in KV — they go to
`storage/passwords` (KV keeps only `secret_set` / `password_set` flags). The one
exception is notification webhook URLs: they are stored in KV
(`copilot_notify_config`, copied into each `copilot_notify_deliveries` doc), and
for WeCom / Slack / Teams / generic webhooks the URL itself is the credential.

| Collection | Contents |
|-----------|----------|
| `copilot_conversations` | NL→SPL turns (user-scoped). |
| `copilot_favorites` | Saved (favorited) NL→SPL queries (user-scoped). |
| `copilot_kb` | RAG knowledge base chunks + vectors. |
| `copilot_triage_results` | Triage run outputs. |
| `copilot_assets` / `copilot_identities` | Enrichment CSV fallback. |
| `copilot_reports` | Scheduled reports (`_key` = boundary key → idempotent firing). |
| `copilot_notify_config` | Notification config (single doc `_key=config`). |
| `copilot_notify_deliveries` | Delivery outbox (one doc per `kind:ref:target`). |
| `copilot_notify_leases` | Per-delivery single-holder lease (SHC anti-double-send). |
| `copilot_analysis` | Investigation/triage archive (owner-attributed, 30-day TTL). |
| `copilot_llm_health` | Per-provider failover health / breaker (`down_until`). |
| `copilot_baseline_rules` / `_results` / `_runs` | Compliance rules, per-host results, run summaries. |
| `copilot_eol_catalog` | Local OS EOL mirror (product:cycle keyed). |
| `copilot_state` | Per-user key/value UI state (`/api/state/{kind}/{key}`; `_key` = sha1(user\|kind\|key)). |
| `copilot_tickets` | ServiceNow/Jira tickets opened from investigations or reports. |
| `copilot_solutions` | Solutions library: validated (question, index, SPL) examples used as NL→SPL few-shot. |

---

## Notification outbox lifecycle

Scheduled reports are pushed by the `report_push` tick job (`copilot_notify.tick_report_push`):
for each period ticked under Notifications > schedule that has an enabled target bound to it, the
current boundary's archive is dispatched once the configured hour (in the configured time zone) has
passed. A claim doc `report-push:{period}-{boundary}` in `copilot_notify_leases` makes it once per
boundary; a failed dispatch (render error, or a KV error while queueing a delivery) is logged and
retried every 30 min, at most 3 times. Claims older than 40 days are purged. Requires the
`reports` entitlement. Report and alert card labels (and the target test message) follow
`[reports] language`; there is no separate notification language. The generic JSON webhook's
`fields` keys are a fixed machine contract and stay the same (Chinese) names in every language;
only the title and field values are translated.

- **Catch-up.** If splunkd is down from a push's due time until its boundary ends, the next tick
  pushes that previous boundary's archive, provided it is complete, was never pushed (no claim),
  its due time is at most one period length ago, and the period was not enabled after that due
  time (`schedule.enabled_at`, recorded on save, and reset when the period gets its first
  enabled target, so a boundary that came due while the period had no target is never pushed
  late). A period saved before 2.0.13 has no
  `enabled_at` and counts as just enabled: the first tick after upgrade stamps it with the
  current time and makes no catch-up, so it never pushes the previous and the current boundary
  together; catch-up applies from then on. A hand-edited non-numeric `enabled_at` is treated the
  same way. If the stamp can't be saved, the tick retries it every time and logs a warning at most
  once an hour. At most one catch-up per period per tick; older boundaries are never pushed.
- **Time zone.** Saving the schedule rejects a time zone the runtime can't resolve
  (`notify_tz_unknown`). A runtime with no tz database at all (Splunk's bundled Python on Windows
  may lack `tzdata`) accepts any name with a warning; pushes then use UTC hours, and
  `push_due_at` logs a warning per unresolvable zone at most once an hour.
- **Due time is anchored to the UTC boundary.** The push fires at the first configured local hour
  at or after the period's UTC boundary start. In a zone ahead of UTC with `hour` < the offset
  (e.g. Asia/Shanghai, hour 07 < +8), that hour falls on the next local day, so the daily report
  is pushed about 23 h after it was generated. The schedule form shows a hint when this applies.
- **A hand-edited `schedule` that isn't an object** (or whose `periods` isn't a list) counts as
  nothing scheduled; saving the schedule form repairs it.
- **Enabling a period mid-period** pushes the current boundary's archive on the next tick if the
  configured hour has already passed in that boundary; it does not wait for the next boundary.

`dispatch_report` / `dispatch_alert` enqueue one delivery per eligible target,
idempotent on `_key = "{kind}:{ref}:{target_id}"` (via KV `insert_if_absent` —
re-enqueueing the same ref+target is a no-op). The `outbox` tick then delivers
due jobs:

```
queued ──deliver──▶ sent
   │                  ▲
   │   (retryable     │ ok
   │    failure)      │
   └──▶ failed ──backoff──┘   (next_attempt_at = now + exp-backoff ±15%)
          │
          └──▶ dead   (max_attempts reached, or non-retryable 4xx)
```

- **Backoff:** exponential from 30 s, capped at 1 h, jittered ±15% (no RNG —
  derived from the clock so it's deterministic in tests).
- **Channels:** Feishu, DingTalk, WeCom, Teams, Slack, email (SMTP) and a
  generic JSON webhook (`bin/copilot_channels.py`). The outbox is
  channel-agnostic; only validation, payload rendering and the send differ.
  Feishu / DingTalk / WeCom / Slack / Teams URLs must be `https` on the vendor's
  host allow-list; the generic webhook must be `https` and is refused if the
  host is (or resolves to) a private / loopback / link-local / metadata address,
  with the connection pinned to the checked IP. Redirects are never followed.
- **Retryable vs dead:** network errors, 5xx and 429 retry; other 4xx, 3xx,
  and app-level rejections (Slack non-`ok` body, Feishu non-zero `code`,
  DingTalk / WeCom non-zero `errcode`) die immediately, except the vendors'
  rate-limit codes (Feishu 9499, DingTalk 130101, WeCom 45009), which retry. SMTP 4xx retries,
  5xx dies. Retryable failures die after `max_attempts` (default 6).
- **Secrets:** per-target signing secrets (Feishu, DingTalk) and the single
  global SMTP password live in `storage/passwords` and are fetched at send time;
  KV only records `secret_set` / `password_set`. The webhook URL itself (for
  WeCom / Slack / Teams / generic webhook the URL *is* the credential) is kept
  in KV (the notify config and each outbox delivery doc) and never returned by
  the API — only its host and a set-flag.
- **Egress masking:** alert cards get a pattern-based pass before rendering for
  every channel (IPs and emails per the masking mode; airgapped is a no-op). If
  that fails, the alert is not enqueued (fail closed). This is best effort, not
  the LLM masking boundary: usernames, hostnames and report text reach the
  channel as written, so cards and reports carry real values (COMPLIANCE.md §4,
  *Scope*).

### SHC concurrency — the delivery lease

KV has no compare-and-set on field values, so a naive "flip status to sending
then send" still lets two SHC members process the same due job and **double-send**
(one duplicate card / message). The fix is a single-holder **lease** per delivery
(`copilot_notify_leases`), claimed with `insert_if_absent` — the one CAS-like
primitive KV gives us (a unique-`_key` insert that 409s if the key exists, the
same primitive `enqueue` already trusts to serialize SHC races). Only one
member's insert wins; the losers skip. The lease is released after each attempt
(so a retry re-claims on a later tick), and a holder that dies mid-send is
reclaimed after `_LEASE_TTL` (300 s). `enqueue` idempotency separately prevents
double-**queueing**; the lease prevents double-**sending**.

---

## OS EOL catalog sync

EOL verdicts read only the **local** `copilot_eol_catalog`. It's populated
out-of-band by `bin/eol_sync.py` — the only part of the EOL feature that touches the
public internet (endoflife.date), and an admin runs it manually / on their own
schedule, never during evaluation:

```bash
splunk cmd python3 bin/eol_sync.py --session-key <SK> --products ubuntu,rhel,debian,centos
# or --auth user:pass ; --dry-run to preview ; --selfcheck for the offline test
```

stdlib-only (urllib/ssl), pulls from endoflife.date, transforms, and
`eol_bulk_upsert`s. **Airgapped:** just don't run it — OS-EOL rules then record
`error` (catalog miss), and nothing else is affected.

---

## Investigation REST API (automation)

An external service (a SOAR, a ticket sync) can run investigations without the UI.
The account needs the `copilot_write` capability (role `rst_copilot_analyst`), and the
licence must include Alert Investigation. Calls are synchronous: allow 240 s on the
client (the server caps the LLM at 180 s), and keep concurrency low (2–3), since each
request holds one handler process.

```bash
# New investigation. name= is required by every admin_external create (400 without it).
curl -k -u svc_user https://localhost:8089/servicesNS/nobody/rst_splunk_ai_copilot/admin/copilot_investigate \
  -d name=result -d output_mode=json -d lang=zh -d masking_mode=cloud \
  --data-urlencode alert='{"src_ip":"203.0.113.10","user":"j.chen","_time":"2026-10-28T10:00:00Z"}'

# Follow-up question on an earlier investigation (by its analysis_id).
curl -k -u svc_user https://localhost:8089/servicesNS/nobody/rst_splunk_ai_copilot/admin/copilot_investigate \
  -d name=result -d output_mode=json -d op=followup -d analysis_id=<id> \
  --data-urlencode question='203.0.113.10 最近 7 天还连过哪些主机？'
```

- The entry's `analysis` field is the conclusion as JSON text (summary, severity,
  confidence, is_likely_false_positive, timeline, attack_chain, mitre_techniques,
  affected_assets, recommended_actions, tool_trace, evidence_check, spl_check).
  `analysis_id` is its record in the Investigations archive (empty if the archive
  write failed); read it back with `admin/copilot_analysis` `op=get id=<id>`.
- `op=followup` takes `question` (up to 2,000 characters) and either `analysis_id`
  or `investigation` (the conclusion JSON, posted back). With `analysis_id` the
  original alert comes from the archive; `alert` and `context` may also be given.
  The answer has the same structure: the summary answers the question first, the
  other fields merge the earlier conclusion with the new evidence, and
  `parent_id` / `followup_question` name what it continues. Its own `analysis_id`
  can be followed up again.
- In cloud and private mode the earlier conclusion is masked with the same
  placeholders as the alert. In the question, IPs, emails, secrets and values already
  known from the alert or the conclusion are masked; a username or hostname named only
  in the question is sent as typed. A follow-up on an investigation run in airgapped
  mode is refused in cloud / private mode (it has no masking record).
- Records stay in the archive for 30 days; a follow-up on an older one fails with
  "is not an investigation in the archive".
- The per-user rate limit (`[limits]` in copilot.conf) applies to the service account
  like any user.

---

## Gotchas

- **KV init timing:** right after `splunk restart`, KV data endpoints return 503
  `KV Store is initializing` for ~30–60 s *after* handler endpoints already
  answer 200. Poll a KV **data** endpoint
  (`storage/collections/data/<coll>?limit=1`) for readiness, not just the
  handler.
- **License-gated endpoints** (reports/investigate/incident/detection) return
  `license_required` on an unlicensed instance; smoke them by calling the module
  function directly under `splunk cmd python3` with a session key.
- **Persistent-mode handlers** need `splunk restart` to reload edited Python.
- **UI-only updates:** rebuild the SPA (`cd frontend && npm run build`) and copy
  `appserver/static/copilot_ui/` into the app — don't reinstall the whole `.spl`
  on a host that has the vendored agentic stack (it would overwrite `bin/lib`).
- **Logs:** everything the copilot emits lands in `index=_internal
  sourcetype=copilot:*` (audit events under `sourcetype=copilot:audit`, which
  need `| spath` to unpack the JSON payload).

---

## Self-checks

Every non-trivial module carries an offline `demo()` self-check
(`python <module>.py`) that runs with no Splunk and no network — pure logic,
state machines, validation, and fake-KV round-trips. Run them after edits;
`py_compile` + the demo passing is the first gate before any real-machine smoke.
