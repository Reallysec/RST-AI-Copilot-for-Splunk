# Release Notes

Customer-facing changes per release. A tag cannot publish without its
`## <version>` section here: the release workflow lifts that section into the
GitHub Release body and fails when it is missing.

<!-- Sections, in this order, leaving out empty ones: Before you upgrade, New, Improvements,
Fixes, Security, Upgrade notes (as ### headings). Every version also needs its Chinese
section in RELEASE-NOTES.zh.md. Both go into the update manifest, the package and the
GitHub Release. -->

<!-- Release commit checklist: bump the version in app.manifest, default/app.conf,
frontend/package.json (+ lock) and release.yml's default, and set
app.manifest "releaseDate" to the date in this file's "## <version> — <date>"
heading. A tag build fails when version or releaseDate do not match. -->

---

## 2.2.1 — 2027-01-01

### Improvements

- The self-contained package is about a quarter smaller (19 MB instead of 26 MB). Nothing
  was removed that the app uses.
- The app icon is sharp on high-resolution screens and on Splunkbase.
- Splunk Enterprise 10.6 is now listed as supported. 2.2.0 was already tested on it.

### Fixes

- Activating a license no longer writes two "store_encrypted_credential failed" errors to
  the Splunk log. The activation itself was not affected.

## 2.2.0 — 2026-12-30

### New

- Guided troubleshooting for data that does not arrive, alerts that do not fire and slow
  searches. It checks from cause to symptom and names the first broken step. Open it from
  the Troubleshoot tab in Platform health, from the buttons next to slow or skipped
  searches, stale sourcetypes and deployed rules, or by asking the AI.
- Five more platform checks: forwarders that went silent, blocked index queues, free disk
  space, search concurrency, and accelerated data models that are incomplete or report an
  error.
- Enterprise: "Dig deeper" lets the AI run its own read-only searches to find the cause
  behind failing platform checks, and lists the searches it ran.

### Improvements

- An alert investigation now starts with the logs around the alert, recent AI conclusions
  about the same IP, account or host, and matching knowledge base passages. The data is
  masked before it is sent to the model. The logs are read with the analyst's own
  permissions and only from allowed indexes. To turn this off, set `auto_context = 0`
  under `[investigate]`.
- You can ask follow-up questions in the investigation dialog.
- The platform check-up report follows the interface language.
- An investigation can now use more than 4096 output tokens when `max_tokens` under
  `[llm]` is set higher.

### Fixes

- Kimi on synthetic.new no longer spends the whole output limit on thinking as often,
  which made investigations fail with "did not return valid JSON".
- An AI answer that comes back empty or cut off is requested once more with twice the
  output limit.
- When an installed license stops working, the dialog says why (revoked, expired, node
  limit reached, license server unreachable) instead of offering a trial.
- One failed AI run no longer writes more than 100 error lines to the Splunk log, which
  could turn the "Internal errors" check red.

## 2.1.1 — 2026-12-27

### Fixes

- Activating a different license no longer removes the installed one when the license
  server refuses the new license or cannot be reached. The installed license keeps working
  and the page shows the reason.
- Once a license is revoked, using an Enterprise feature opens the license prompt. The
  features were already blocked, but the interface still showed them as available.
- The settings page shows the saved choice for certificate verification in audit forwarding.
- "Before you upgrade" no longer appears in the update notice and the update history once
  the upgrade is done.

## 2.1.0 — 2026-12-27

### Before you upgrade

- The license changes. The core of the app is now open source under the AGPL-3.0. The
  Enterprise modules are under a new Commercial License Agreement, version 2.0, which
  replaces the End User License Agreement. An administrator is asked to accept it the
  next time a license is activated; a license that is already active keeps working.
- Scripts that activate a license over REST must send `accepted_terms`. See the
  installation guide.
- Mail is now sent only when the mail server's certificate can be verified. If yours uses
  an internal CA, add that CA to the operating system's certificate store first.
- Applying or rolling back a data-onboarding configuration now needs the Splunk capability
  `admin_all_objects`; the role `rst_copilot_admin` alone is not enough.
- Custom baseline rules may contain only read-only SPL. A rule that uses backtick macros,
  `rest` or `savedsearch` shows an error until it is rewritten.

### New

- Two editions instead of three: open source and Enterprise. Alert triage, alert
  investigation in a single pass, the detection-rule copilot, the platform-ops copilot,
  alert noise reduction and reports on demand no longer need a license.
- The source code of the open source edition is published at
  https://github.com/Reallysec/RST-AI-Copilot-for-Splunk. The account menu links to it.

### Improvements

- Opening the app no longer asks every user to accept a license agreement.
- The MCP server no longer runs without an Enterprise license.

### Security

- The read-only check on SPL now covers every command, including those in subsearches, and
  refuses commands it does not know, `foreach`, and lookups that contact outside servers.
- The index whitelist can no longer be bypassed with `IN`, `OR`, `NOT` or a subsearch.
- The MCP server's AI tools no longer search Splunk themselves, and a revoked MCP token
  stops working at once.
- Users without administrator rights no longer see full webhook addresses, and request
  headers for audit forwarding are stored encrypted.
- Changing the address of a mail server, ticketing system or audit webhook requires
  entering its password or token again.
- The knowledge-base sync includes only Splunk objects that every user may read.

## 2.0.25 — 2026-12-04

- The upgrade dialog that opens on a paid feature now links to the trial application
  on reallysec.com. Before, it mentioned the trial but offered no way to start one.
- Dates and times follow the interface language instead of the browser's. A Chinese
  interface in an English browser showed them in English format, and the reverse.
- When the interface starts in English, the page is now marked as English, so screen
  readers read it with an English voice and the browser no longer offers to translate it.

## 2.0.24 — 2026-12-03

- When the index is left on automatic, the answer header now shows the index the
  generated search actually uses. Before, it stayed blank.
- "Re-run on this index" now really runs the search on the chosen index. Before, it
  changed the label and ran the original search. Commands after the first pipe are
  kept as written.
- Replaying a conversation from history runs the stored search on its own index
  instead of generating it again.
- Retrying a failed question replaces the failed turn instead of leaving the error
  above a second copy.

## 2.0.23 — 2026-11-25

- The app manifest no longer restricts the Splunk Enterprise version (Splunkbase's upload
  check rejected the 2.0.22 range). Supported versions are unchanged: 10.0 to 10.5.
  No functional changes.

## 2.0.22 — 2026-11-25

- The app manifest states the supported Splunk Enterprise versions (10.0 to 10.5) as a
  range that Splunkbase's package validation accepts. No functional changes.

## 2.0.21 — 2026-11-25

- Baseline checks now work on the Splunk CIM. The built-in CIS rules and host discovery
  grouped by `Endpoint.dest`, a field the CIM does not define, so every search returned
  nothing; they now read `Ports.dest`, `Services.dest` and `Processes.dest`, and the OS
  end-of-life rule reads `All_Inventory.OS.os`. Rules imported from the old pack are
  corrected automatically. Verified on Splunk_SA_CIM 8.8.0.
- Baseline rules marked Linux or Windows are no longer judged on hosts that the CIM
  inventory shows run the other platform, so a mixed fleet no longer fails the Windows
  firewall rule on every Linux host.
- The English UI shows the built-in baseline rules, their remediation and the scan
  results in English.
- A question scoped to an index now gets that index's field names when it holds five
  sourcetypes or fewer, instead of the model guessing them (fallback and Splunkbase
  packages).
- When a model's thinking uses up the output budget, the error only suggests turning
  Thinking mode off for providers where that setting works; for MiniMax, Kimi, GLM and
  similar it suggests a non-reasoning model or a smaller request, in the UI language.
- Demo alerts no longer label themselves as demo data, so models judge them as real
  alerts. Remove demo data and load it again to get the new events.

## 2.0.20 — 2026-11-25

- Every page has one primary action. Rarely changed options sit under a collapsed
  Advanced section: triage caps and time window, the detection rule type, the MCP search
  account and client examples, knowledge-base upload metadata and the Splunk-objects
  sync card.
- The home page has a single setup checklist (model, license, allowlist, demo data,
  first question) that points at the next step. Collapsing it is remembered for all
  users of the server.
- Pages show each figure once; repeated summary cards and explanatory banners are gone.
  Posture tiles open the alerts, baseline and platform pages they summarise.
- In chat, "Explain these results" is the main follow-up and the save options share one
  menu.
- Deleting a conversation and revoking an MCP token ask first and state what is lost.
  Onboarding offers rollback only after it has written files.
- The field dictionary scan stays disabled until an index and a sourcetype are picked.
- License activation and deactivation are disabled for non-administrators, with the
  reason, instead of failing after a click.
- Screen readers get names for index pickers, file downloads, reactions and toggles,
  and pressed / expanded state. A disabled button keeps its name alongside the reason.
- Parse and timeout errors name SPL and Splunk; an unreadable audit log says so instead
  of reporting audit as off.

## 2.0.19 — 2026-11-22

- Detection rules deployed from the app now carry their schedule trigger and, on ES,
  the notable action, so they fire and create notables. Editing a deployed rule keeps
  a severity the editor has no name for instead of overwriting it.
- Applying noise reduction or an SPL rewrite a second time keeps the original search in
  the rule's backup, so a restore goes back to the search before the first change.
- Editing a baseline rule keeps its coverage query and dependency. The rules list shows
  whether a rule is built-in or custom, and importing the defaults reports its result.
- Onboarding dry-run tests the props you edited, not the saved ones. Rollback asks
  first and undoes only the files the last apply wrote.
- Triage: escalating asks once per action, including bulk escalation and escalation from
  the investigation dialog. Saved runs can be opened before a run. Switching runs clears
  the compare tray and ticked clusters.
- The alerts bulk bar acts only on ticked alerts still on screen. On an edition without
  auto-triage the alerts page no longer calls it and says it is not included.
- The investigation report is built once and shared by Copy, Export and Feishu; a failed
  Feishu send shows the error and can be retried. Opening another alert clears the
  previous alert's ticket.
- Read-only accounts see write actions (investigate, remember, save to Splunk, Feishu,
  noise suggestions, report generation, ES write-back) disabled with the reason, instead
  of failing after a click. Audit-forwarding and threat-intel settings are readable by
  administrators only.
- The MCP server can be turned off after the license lapses.
- Embeddings can be switched off without a passing connection test. A rejected model
  save no longer leaves an entry without a key. A refused restart or update install
  shows the error, and the install can be retried.
- Failed deletes in the knowledge base, solutions and baseline rules are reported as
  failures. Status tiles on the home and posture pages distinguish loading, never run
  and unreadable.
- Validation errors from system settings and the embeddings test appear in English in
  the English UI, and the Chinese UI no longer shows leftover English strings.

## 2.0.18 — 2026-11-22

- Installing asks nothing and needs no file edits. The LLM, license, notification
  channels, ticketing, audit forwarding, threat intel and embeddings are all set in the
  app; a save takes effect on the next request without a restart and survives restarts
  and upgrades. A feature whose connection is not set up says so and names the page
  to fill in, instead of failing.
- Threat-intel lookup can now be set up on Outbound channels → Threat intel (endpoint,
  allowed hosts, auth header, API key) instead of editing copilot.conf. The key is
  stored encrypted in storage/passwords. The endpoint must be HTTPS, contain
  `{indicator}` and point at a host on the allow list; private addresses are refused,
  and changing the endpoint, hosts or header asks for the key again. A key already set
  in copilot.conf keeps working.
- Until the LLM is configured, administrators see an initial-setup card on the home page
  with the two steps: the model (required) and a license (optional; without one the app
  runs as Community). Other users do not see it.
- ES risk-based notables now use the risk object (user or system) as their entity in
  triage, the alert feed and noise statistics, instead of the search head that wrote
  the notable. In cloud and private mode a user-typed risk object is masked wherever
  it appears, including the notable's drilldown and contributing-events searches,
  where the login used to reach the LLM in clear.
- Suggested searches quoted in prose (`Run 'index=* host="WS-FIN-07" latest=now' to …`)
  are read up to their closing quote, so they are no longer marked as syntax errors.
- The investigation audit row's refused-calls count now counts only guard refusals and
  budget stops, matching the retrieval trace; a tool that ran and failed is no longer
  counted as refused.
- Batch triage keeps dispositions per run. Cluster numbers start again at 1 in every
  run, and a disposition set on a cluster in one run used to show on the cluster with
  the same number in the next run, where "Write back to ES" would send it to that
  cluster's notables. A new run now starts with no dispositions; a saved run shows its
  own when reopened. Dispositions made before this release are not carried over to
  any run. Dispositions of a run nobody saved (auto-triage runs included) are kept
  for 30 days, like the Investigations archive.
- Writing a triage disposition back to ES skips notables that already have that status
  and disposition, so writing back twice no longer adds a second identical
  "False positive (Copilot triage)" note. The message says how many were left as is.
- An archived triage run in Investigations has an "Open in Triage" button. The run
  opens on the Triage page with its dispositions, and when ES is installed each
  cluster shows the current ES status and disposition of its notables, so you see
  what changed before writing back. Write-backs from a reopened run name the archive
  record in the audit log. Clusters whose alerts are not ES notables can no longer be
  written back, on any run.
- "Write back to ES" only sends clusters that have a disposition. A cluster left
  undisposed is skipped (the message says how many) instead of resetting its notables
  to New, and the button waits until a run's dispositions (and, on a reopened run,
  its ES states) have loaded. Any write-back, including the one in the investigation
  dialog, that would reopen notables ES has resolved or closed asks first, and so does
  one for notables whose ES state it could not get. IDs that are not ES notable IDs
  are left out and counted instead of failing the whole write-back.
- Investigation API: a follow-up question can be asked on an earlier investigation
  (`op=followup` with `analysis_id` and `question` on `admin/copilot_investigate`).
  The agent searches to answer it and returns an updated conclusion in the same
  structure, evidence check included, archived with a link to the investigation it
  continues. In cloud and private mode the question and the earlier conclusion are
  masked before they reach the LLM (a name that appears only in the question is
  sent as typed). Every investigation now returns its archive id
  (`analysis_id`). See "Investigation REST API" in docs/operations.md.

## 2.0.17 — 2026-10-28

- Alert investigation shows its retrieval trace: each search the agent ran, with its
  SPL, hit count and duration. Searches the read-only or index guard blocked are marked
  refused, separately from searches that failed. The trace is saved with the analysis
  record and shows again when the record is reopened.
- When the agentic investigation does not finish, the simplified analysis that takes
  over reuses the evidence the agent already gathered instead of seeing only the alert,
  and the result carries a notice saying so. The context count on an investigation is
  now the number of events and rows it was built from.
- Claims in an investigation report that the retrieved evidence does not back (an IP,
  user, host, hash or time that no search returned) are marked unverified in the
  dialog, the exported report, tickets and notification cards.
- Cloud and private masking now replace values with placeholders that are reversible
  for the current request only. The agent's searches run on the real values, so
  entity-based follow-up searches find events again, while the LLM still never sees
  them. Reports and generated SPL show the real values. IPv6 addresses are masked like
  IPv4, and a sample pasted into data onboarding or a generated query sent back to be
  explained is masked before it reaches the LLM.
- Masking protects what is sent to the LLM. Incident reports, tickets and notification
  cards sent to your own channels carry the real values; the documentation now says so.
- The chat page's result table shows real values; masking applies only when those rows
  are sent to the LLM (explain, triage, investigate). Previously cloud mode showed lossy
  masks such as `j***n`, which also merged different users into one triage cluster.
- The chat answer header now counts events or statistics rows, in Splunk's own terms;
  `streamstats` / `eventstats` searches count as events.
- PowerShell `-enc` / `-EncodedCommand` payloads are decoded by the app instead of being
  left for the model to guess, and in cloud and private mode the raw encoded payload is
  no longer sent to the LLM.
- AI answers (investigation, triage, explain, NL→SPL explanations, detection rules,
  platform and onboarding readouts) follow the language selected in the Copilot UI
  instead of the Splunk URL locale. Incident reports, tickets and notification cards are
  fully localized.
- Triage: index-mode triage on a non-ES alert index now clusters on its search-time
  fields (signature, source, user) instead of folding all alerts into one cluster.
  Clusters the model left unrated are shown as not rated, without a placeholder
  severity, rank or attack intent, and are no longer counted as scored. Rated clusters
  get unique ranks.
- Agent searches: ISO-8601 timestamps in `earliest=` / `latest=` now work instead of
  matching nothing. The default cap is 12 tool calls per turn (was 8), and NL→SPL and
  detection get a 150 s budget (was 120 s). Changes to `[agentic]` settings and the
  agent index whitelist apply without a restart, and if copilot.conf cannot be read the
  agent index whitelist allows no index instead of every index.
- Triage samples keep the user, source, destination and rule fields; Splunk's
  `date_*` / `punct` fields no longer push them out, so the model sees who an alert
  is about. A masked name the model writes without its number is no longer guessed:
  it is shown marked `[unresolved]` / `[未还原]`.
- Triage: a cluster grouped by a username (or another value masked by field name)
  no longer sends that value to the LLM in clear; it gets the same placeholder as
  the alert samples. The agent no longer runs a search on a real name with a
  placeholder number attached (`j.chen#1`), or on a masked name or IP it altered or
  made up (`x.***n` for `j.***n#1`, `10.9.x.x`), or on a numbered placeholder it was
  never given, which could have searched other users' data or matched nothing; it is
  told to copy the placeholder exactly.
- Masked IPs the model abbreviates (`10.10.20.x#1/x#2`) are restored to both
  addresses in what the analyst sees in interactive triage, investigation, readouts,
  chat and reports. An agent search that still contains such a fragment is refused
  instead of running with the second address silently dropped.
- History lists and "latest" views now really show newest first: analysis records,
  reports, conversations, favorites, notification deliveries, baseline results and
  triage runs. The app's sort requests were in a form the Splunk KV store ignores, so
  these came back in storage order.
- Investigations (and event explanations) keep their searches on the alert's own time.
  The alert time is now recognized in every form Splunk shows it (with a zone name such
  as GMT, as an epoch, or as m/d/Y), and a search window relative to "now" is refused with
  the absolute window to use instead. The agent is also given the alert time as a
  search bound, so it no longer mistakes the end of the suggested window for the alert.
- SPL in AI answers (recommended actions, triage recommendations, explanations, generated
  and optimized SPL) now runs as written: ISO-8601 `earliest=` / `latest=` time bounds are
  converted to forms Splunk matches (they used to match nothing), including inline SPL
  outside code spans, and a trailing `|` is removed. A `|` written before a leading
  search term (`| index=… sourcetype=…`, which Splunk rejects as an unknown command) is
  dropped too.
- SPL suggested in triage recommendations, investigation recommended actions and
  explanation next steps is checked with Splunk's own parser (parsed only, never run). A
  snippet Splunk would reject is marked "Syntax error" / 「语法错误」 next to its item,
  with the parser's message. A snippet that names an index you can't see is marked
  "Index not found or not permitted" / 「无此索引或无权限」, and one that names an
  index with no events "Index has no data" / 「索引无数据」. Index marks are given on
  standalone search heads only, not on search heads with distributed search peers.
- `| copilot "<question>"` accepts questions that contain `=` (for example
  `| copilot "show events where user=admin"`), which used to fail with "Unrecognized
  option". A mistyped option such as `rn=f` is reported with the option it resembles.
- Date-only time bounds in suggested and generated SPL (`earliest=10/01/2026`, or an
  ISO date) are completed to midnight (`10/01/2026:00:00:00`), so they run on Splunk
  instead of failing with "Invalid value".
- The agent's searches are refused, with the form to use instead, when their time
  bounds would be rejected or silently mishandled by Splunk: an invalid time format, a
  bound inside an OR branch or NOT group, the same modifier written twice, or an empty
  window where earliest is at or after latest, absolute or relative (equal bounds such
  as `earliest=@d latest=@d` used to return nothing without an error).
- Prompts ask the model for full timestamps with four-digit years, each time modifier
  once, `latest` after `earliest` (a window around an alert's time, not the same value
  twice), and no write commands (`collect`, `outputlookup`, `sendalert`, …) in SPL
  suggested to analysts.
- SPL the AI writes for analysts (triage, investigation, explanations, NL→SPL,
  `| copilot`, platform readouts) is asked to use only index, sourcetype, field and
  lookup names from the question, the alert, the schema or its own search results; to
  use the index the question names, else the alert's, rather than assuming
  `index=main`; and not to invent lookups or command options.
- When an agent search names no index and finds nothing, the agent is told that only
  the default indexes were searched and to list the indexes first, so it stops
  repeating empty searches before finding where the data is.
- The chat result table's row selector reads "First [50] rows" instead of
  "SIZE [50] rows".
- Investigation recommended actions no longer show double numbering. The English UI
  shows English alert-type and attack-phase labels and incident-report titles. Long
  record titles are cut at a word boundary with "…", and long indicator chips wrap
  instead of overflowing.

## 2.0.16 — 2026-10-09

- New Splunkbase package `RST-AI-Copilot-for-Splunk-<version>-splunkbase.spl`. Its
  in-app updater is off; update it through Splunk's Apps > Manage Apps. The updater is
  controlled by `[update] enabled` in copilot.conf, so admins of a GitHub install can
  also turn it off with `enabled = 0` in local/copilot.conf.
- Ticketing (Jira Data Center): wiki markup in alert data (strike-through, underline,
  superscript, subscript, images, headings, and lines that would close a code block) is
  now shown as plain text instead of being rendered, and dates and hostnames no longer
  show stray backslashes.
- License page: non-admin users see the admin-only notice on first load instead of a
  backend error.
- An offline license bound to another host now says so and points to Settings → License,
  and English license messages name the real Settings → License page.

## 2.0.15 — 2026-10-08

- Right after a splunkd restart, while the KV store is still starting up, users who had
  accepted the EULA are no longer asked to accept it again, and saving push or
  notification settings (targets, SMTP, schedule) no longer overwrites the stored
  configuration with defaults. These requests now fail with "KV Store is not available
  right now" and succeed on retry; the EULA check stays closed until the KV store answers.

## 2.0.14 — 2026-10-08

- Release packages are renamed to `RST-AI-Copilot-for-Splunk-<version>-selfcontained.spl`
  and `-fallback.spl`, and the GitHub repositories to `Reallysec/RST-AI-Copilot-for-Splunk`.
  The app id is unchanged, so license, data and settings carry over. The in-app update
  from 2.0.13 or earlier fails once: install this release from the Releases page via
  Apps > Manage Apps > Install app from file with "Upgrade app" checked; later updates
  work online again.
- The selfcontained package supports Linux x86_64 only. On ARM (aarch64) hosts use the
  fallback package.
- LLM failover is out of Beta. When the primary provider times out, refuses the
  connection or returns a server error, the request moves to the next provider, and the
  audit log records which provider served it. A hung provider now fails over after
  `[llm] timeout_seconds` instead of waiting for the whole agentic turn.
- Trusted time for license checks uses HTTPS only; the UDP/NTP fallback is removed.
- Ticketing: Jira Data Center is supported (personal access token); Jira Cloud tickets
  keep bold text and links; ServiceNow incidents no longer set non-default category and
  contact type values. Ticketing stays Beta.
- Microsoft Teams: current Workflows webhook addresses (`*.environment.api.powerplatform.com`)
  are accepted. Webhook credentials no longer appear in delivery errors.
- Update downloads that fail report the HTTP status or "update source unreachable"
  instead of an internal error.
- License page: features that cannot run on this host are shown as locked, including on
  hosts without a readable hardware fingerprint, with a hint that names the cause; legacy
  licenses show "All features".
- Scheduled report push: a target bound after a schedule was enabled no longer triggers
  a catch-up push; a hint shows when the push hour falls on the next local day; a
  hand-edited schedule no longer stops pushes.
- `| copilot` and `| splexplain` errors use the user's language right after a Splunk
  restart.
- The EULA dialog's language toggle switches the whole dialog.

## 2.0.13 — 2026-10-07

- Scheduled report push: a report missed while Splunk was down is pushed once when it
  comes back. Pushes configured before 2.0.13 start catching up from the first push
  after the upgrade, so the upgrade itself never sends two reports at once.
- Alert push cards follow the report language setting.
- An unknown push time zone is now reported as an error instead of silently falling
  back to UTC.
- Generic webhook payloads use the same field names in every language; only the card
  text is translated. If you parsed the English field names that English-mode report
  webhooks sent in 2.0.12 ("Period", "AI calls" and so on), switch back to the fixed
  field names.
- License page: on a search head cluster member refused by the node limit, and on an
  offline license file without feature keys, features that cannot run on this host are
  shown as locked and are no longer counted as unlocked.
- License page: "expiring soon" now appears 7 days before expiry instead of 30.
- More license errors are shown in the interface language.
- Accepting the EULA right after a Splunk restart no longer fails while the KV store is
  still starting; the dialog asks you to retry.
- The EULA dialog can switch the agreement text between Chinese and English.
- License service rate limits (HTTP 429) are retried after 5–30 minutes, staggered per
  host, instead of waiting a day.

## 2.0.12 — 2026-10-06

- In-product EULA acceptance: every user accepts the current EULA in the app before
  first use, and again after each EULA version change, in every edition including
  Community. Until then the app's REST requests are refused. The `| copilot` and
  `| splexplain` search commands, the MCP server and background tasks are not affected.
  Accounts used only for direct REST calls must open the app once and accept.
- EULA 1.4: acceptance wording for the in-app click-accept, more detail on the host
  fingerprint (including the locally generated host id), and the license service is
  hosted in the Hong Kong SAR.
- Hosts first activated on 2.0.10 or earlier move to the current fingerprint binding
  about 5 minutes after the upgrade, without using an extra node. Offline licenses are
  not affected.
- A host refused because the license's node limit is used up (for example an extra
  search head cluster member) now shows "License node limit reached" instead of
  "license server unreachable", and the License page warns as soon as the host is
  refused, before paid features stop at the end of the grace period.
- Search head cluster licensing is no longer Beta. See INSTALL.md §4.1.
- Scheduled report push now delivers: each report is pushed once per period to the
  notification targets bound to that period (before, it was never sent). Failed pushes
  are retried. Requires the reports entitlement.
- New setting "Scheduled report language" (Settings > Reports); scheduled reports and
  their push cards follow it.
- Switching the UI language re-renders the open report in the new language (preset
  periods; a custom range offers to regenerate).
- License error reasons such as a clock rollback are shown in the UI language, and pages
  show the real error instead of a generic "Request failed".
- English error messages from the search commands use English feature names.
- INSTALL: Docker containers without a machine-id activate via a persisted host id
  (2.0.11 and later); a rolling restart may be needed after `apply shcluster-bundle`.

## 2.0.11 — 2026-10-06

- Operations reports can now be in English: a report you generate follows the UI
  language, and scheduled reports use `copilot.conf` `[reports] language` (`zh` or `en`,
  default `zh`). Reports archived from 2.0.11 on open in the viewer's UI language; older
  archives show as before. Fixed duplicated section numbers in the Chinese report.
- Search head clusters (Beta): each member keeps its own license state and activates as
  its own node; offline licenses are stored per member, and the License page shows
  whether the installed offline license belongs to this member. Online cluster members
  beyond the license's `max_nodes` now lock after upgrading (before, all members counted
  as one node): check `max_nodes` or move to Enterprise first. See INSTALL.md §4.1.
- Host fingerprint recipe v2 (same as the license server SDK). Hosts already bound by
  the old fingerprint keep working with no re-activation: offline licenses, online
  sessions and sealed-feature keyrings all still accept it, and upgrading uses no extra
  node. Containers with no machine-id and no MAC get a persisted host id instead of
  failing.
- An offline-activated license no longer contacts the license service at all (it used
  to download the revocation list once a day).
- The license check no longer rewrites stored state on almost every request.
- EULA 1.3: company-level terms aligned across the RST product family (liability cap,
  Chinese version prevails, subscription-term warranty, IP indemnity for paid editions,
  audit, export control, 30-day data export after termination, privacy and cross-border
  terms); the data-disclosure section now matches what the app actually sends.
- Product name shown as "RST AI Copilot for Splunk" throughout the app, notifications
  and reports.

## 2.0.10 — 2026-10-06

- License page: the `.lic` file from the license server can now be uploaded or pasted
  as-is. Uploaded files show as a card with the license ID and expiry, the token is not
  shown on screen, and a `.lic` for another product or in the wrong format gets a
  specific error instead of a generic signature failure.
- Enterprise Security: the alert list now shows each notable's current ES status
  (including custom statuses) and its current Incident Review urgency, and the detail
  drawer shows status, owner and disposition. Batch triage ranks ES notables by their
  current urgency.
- Enterprise Security write-back offers the statuses actually configured in ES,
  including custom ones such as "Awaiting Customer", and falls back to the five ES
  defaults when the list cannot be read.
- AI settings: the embeddings max input length (`[embeddings] max_input_chars`) can be
  viewed and changed on the settings page.
- The `| copilot` and `| splexplain` search commands report errors in English when the
  command's `lang=` argument, the Copilot UI language, the Splunk user language or
  `copilot.conf` `response_language` is English.
- Licensing: a `/etc/machine-id` file in a non-UTF-8 encoding no longer crashes host
  fingerprinting.
- Installation guide: new section on running Splunk in Docker, including how to keep the
  license fingerprint stable across container restarts and re-creation.

## 2.0.9 — 2026-10-06

- Fallback package (Windows / ARM search heads): the `| copilot` and `| splexplain`
  search commands now work. Before, they failed to load.
- `| splexplain` shows the real error, for example an AI model that is not configured
  yet, instead of "External search command exited unexpectedly".

## 2.0.8 — 2026-10-06

- Enterprise Security 8: write-back from investigations and triage now works. Notable IDs
  are computed the way ES 8 computes them, a rejected or partial update is reported as an
  error with the reason ES gives instead of as a success, and "False positive" also sets
  the ES disposition.
- ES Incident Review write-back and audit forwarding (syslog / webhook) are out of Beta.
- Audit events record the provider and model that actually answered after LLM failover,
  and usage cost is priced by that model.
- Embeddings usage is no longer priced at the default LLM token price.
- Knowledge base re-indexing no longer stalls on embeddings rate limits or server errors,
  and re-indexes automatically when the embeddings model or endpoint changes.
- A revoked license heartbeat reply is no longer counted as a successful contact with
  the license server.
- EULA 1.2: when a paid license expires or is revoked, you may keep using the app as the
  Community Edition; only the paid features stop.

## 2.0.7 — 2026-10-05

Stability improvements and bug fixes.

## 2.0.6 — 2026-10-04

Stability improvements and bug fixes.

## 2.0.5 — 2026-10-03

Stability improvements and bug fixes.

## 2.0.4 — 2026-10-02

Stability improvements and bug fixes.

## 2.0.3 — 2026-10-02

Stability improvements and bug fixes.

## 2.0.2 — 2026-10-02

Stability improvements and bug fixes.

## 2.0.1 — 2026-10-01

One package for every edition. Install it and you are on the free Community
Edition; import a license under **Settings → Activation** to unlock Professional
or Enterprise on the same install, with no reinstall and your data kept.

- **Community Edition (free, no license):** ask in plain language, multi-turn
  follow-ups, log and SPL explain, knowledge base, field dictionary, data
  onboarding, masking, with no call limit. You bring the model.
- **Professional:** batch triage, alert investigation with incident reports,
  the detection-rule copilot, the platform-ops copilot, alert noise reduction
  and scheduled reports. Seats are counted against the license and shown on the
  activation page; going over only raises a notice.
- **Enterprise:** adds ES notable write-back, ticketing, the MCP server, audit
  forwarding, multi-model failover and offline activation.
- **14-day trial:** every Enterprise feature on one search head, self-serve from
  the activation page.
- **Preview of paid pages:** without the license, triage, detection rules,
  platform health and reports still open. Each shows a preview banner and a
  sample result, and running it opens the upgrade dialog.
- **Online update:** **Settings → Version** checks the public GitHub Release,
  verifies the signed manifest, downloads and installs the new version, then
  restarts Splunk for you (Splunk Enterprise, admin only).
- **License:** the app is proprietary software under the EULA 1.1
  (`docs/EULA.md`, shipped in the package).
- **Fixed:** the self-contained package now runs on RHEL 8 and the official
  Splunk 10 image (glibc 2.28). 2.0.0 and 1.9.1 bundled a cryptography build that
  needs a newer glibc, so the license check and every paid feature failed there.
  The fallback package was not affected.

<!-- zh -->

所有版本共用一个安装包。装上即为免费的社区版；在 **系统设置 → 产品激活** 导入许可，即可在同一安装上原地解锁专业版或企业版，不用重装，数据保留。

- **社区版（免费，无需许可）：** 自然语言查询、多轮追问、日志与 SPL 解释、知识库、字段字典、数据接入、脱敏，调用不限次数，模型自备。
- **专业版：** 批量分诊、告警调查（含事件报告）、检测规则副驾、平台运维副驾、告警降噪和定时报告。席位按许可计数并在激活页显示，超出只提醒。
- **企业版：** 再加 ES notable 回写、工单、MCP 接入、审计外发、多模型故障切换和离线激活。
- **14 天试用：** 一个搜索头上的企业版全功能，在激活页自助领取。
- **付费页预览：** 没有许可时，批量分诊、检测规则、平台健康和运营报告照样能打开，页面上有预览横幅和示例结果，点运行会弹出升级提示。
- **在线更新：** **系统设置 → 版本** 检查 GitHub 公开 Release，校验签名清单后下载、安装新版本，并可一键重启 Splunk（Splunk Enterprise，仅管理员）。
- **许可协议：** 本应用为专有软件，依据 EULA 1.1 使用（`docs/EULA.md`，随包发布）。
- **修复：** 自带依赖的安装包（selfcontained）现在能在 RHEL 8 和官方 Splunk 10 镜像（glibc 2.28）上运行。2.0.0 和 1.9.1 带的 cryptography 需要更新的 glibc，在这些系统上许可校验和所有付费功能都会失败。fallback 安装包不受影响。

---

## 2.0.0 — 2026-10-01

One package for every edition. Install it and you are on the free Community
Edition; import a license under **Settings → Activation** to unlock Professional
or Enterprise on the same install, with no reinstall and your data kept.

- **Community Edition (free, no license):** ask in plain language, multi-turn
  follow-ups, log and SPL explain, knowledge base, field dictionary, data
  onboarding, masking, with no call limit. You bring the model.
- **Professional:** batch triage, alert investigation with incident reports,
  the detection-rule copilot, the platform-ops copilot, alert noise reduction
  and scheduled reports. Seats are counted against the license and shown on the
  activation page; going over only raises a notice.
- **Enterprise:** adds ES notable write-back, ticketing, the MCP server, audit
  forwarding, multi-model failover and offline activation.
- **14-day trial:** every Enterprise feature on one search head, self-serve from
  the activation page.
- **Preview of paid pages:** without the license, triage, detection rules,
  platform health and reports still open. Each shows a preview banner and a
  sample result, and running it opens the upgrade dialog.
- **Online update:** **Settings → Version** checks the public GitHub Release,
  verifies the signed manifest, downloads and installs the new version, then
  restarts Splunk for you (Splunk Enterprise, admin only).
- **License:** the app is proprietary software under the EULA 1.1
  (`docs/EULA.md`, shipped in the package).

<!-- zh -->

所有版本共用一个安装包。装上即为免费的社区版；在 **系统设置 → 产品激活** 导入许可，即可在同一安装上原地解锁专业版或企业版，不用重装，数据保留。

- **社区版（免费，无需许可）：** 自然语言查询、多轮追问、日志与 SPL 解释、知识库、字段字典、数据接入、脱敏，调用不限次数，模型自备。
- **专业版：** 批量分诊、告警调查（含事件报告）、检测规则副驾、平台运维副驾、告警降噪和定时报告。席位按许可计数并在激活页显示，超出只提醒。
- **企业版：** 再加 ES notable 回写、工单、MCP 接入、审计外发、多模型故障切换和离线激活。
- **14 天试用：** 一个搜索头上的企业版全功能，在激活页自助领取。
- **付费页预览：** 没有许可时，批量分诊、检测规则、平台健康和运营报告照样能打开，页面上有预览横幅和示例结果，点运行会弹出升级提示。
- **在线更新：** **系统设置 → 版本** 检查 GitHub 公开 Release，校验签名清单后下载、安装新版本，并可一键重启 Splunk（Splunk Enterprise，仅管理员）。
- **许可协议：** 本应用为专有软件，依据 EULA 1.1 使用（`docs/EULA.md`，随包发布）。

---

## 1.9.1 — 2026-09-30

### Bug fixes

- **Truncated model output:** When a model's answer is cut off at `max_tokens`,
  the error now says the output was truncated and how to fix it (turn Thinking
  mode off, or use a non-reasoning model) instead of reporting "invalid JSON".
- **Platform health AI interpretation:** The interpretation card no longer spins
  forever. A slow model that fails late gets one fallback attempt, and the page
  gives up after 5 minutes with a **Retry** button.
- **Anthropic thinking budget:** The thinking budget is capped at half of
  `max_tokens`. It was 8192, above the cap, which returned HTTP 400.
- **`| copilot` search command:** Results show in the **Statistics** table
  (they were blank rows on the **Events** tab).
- **Triage page:** Defaults to the configured alert-feed index instead of
  `notable`.

### Changes

- **Longer model output:** The default `max_tokens` is raised from 1024 to 4096,
  with per-feature caps of 4096 (onboarding 6144, corrections and incident
  summaries 1024), so reasoning models finish their JSON.
- **Enterprise features enforced:** Audit forwarding (syslog / webhook) and
  multi-provider LLM failover now require the Enterprise entitlement. Without it
  they degrade to the local audit log and the primary provider only, and saving
  those settings returns `feature_sealed`.

<!-- zh -->

### 问题修复

- **模型输出被截断：** 模型回答在 `max_tokens` 处被截断时，错误信息会说明输出被截断以及处理办法（关闭 Thinking 模式，或改用非推理模型），不再报"invalid JSON"。
- **平台健康 AI 解读：** 解读卡片不再无限转圈。慢模型在后期失败时会再尝试一次备用模型，页面 5 分钟后停止等待并提供 **重试** 按钮。
- **Anthropic thinking 预算：** thinking 预算上限为 `max_tokens` 的一半。原来是 8192，超过上限会返回 HTTP 400。
- **`| copilot` 搜索命令：** 结果显示在 **统计信息** 表格中（原来在 **事件** 标签页里显示为空行）。
- **分诊页：** 默认使用已配置的告警源索引，不再默认 `notable`。

### 变更

- **更长的模型输出：** 默认 `max_tokens` 从 1024 提高到 4096，各功能上限为 4096（引导 6144，纠正与事件摘要 1024），推理模型可以完整输出 JSON。
- **企业版功能上锁：** 审计外发（syslog / webhook）与多提供商 LLM 故障转移需要企业版授权。未授权时分别降级为仅本地审计日志、仅主提供商，保存这些设置会返回 `feature_sealed`。
