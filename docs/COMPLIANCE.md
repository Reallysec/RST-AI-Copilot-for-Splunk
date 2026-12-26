# Data Flow, Residency & Compliance — RST AI Copilot for Splunk

Audience: security reviewers, data-protection officers, and procurement. This
document describes exactly what data the app processes, what leaves the Splunk
instance, where it goes, and how it is protected. It reflects the shipped code
(v2.0.x), not aspiration.

---

## 1. Summary

- The app runs **inside Splunk** (it is a Splunk app, not an external service).
- Data leaves your Splunk instance only to the destinations in §2, all configured
  by your administrator. Transport is HTTPS by default; an administrator can
  choose plain HTTP for an on-prem LLM or embeddings endpoint, plain TCP syslog, or unencrypted SMTP. Only the
  LLM provider and the RST License Server are used in normal operation; every
  other destination is optional and off until configured.
- Sensitive log/event data sent to the LLM is **redacted first** per the masking
  mode (see §4). Operational license telemetry contains **no log/event content**.
- The audit trail records **metadata only** — never the raw input or generated output.
- Conversation history and the knowledge base are stored **locally** in the Splunk
  KV store; they are not sent anywhere except as LLM prompt context when you use them.

---

## 2. Sub-processors / external destinations

| Destination | Purpose | Data sent | Configurable | Transport |
|---|---|---|---|---|
| **LLM provider** (none by default — `[llm] base_url` ships blank) | Generate SPL / analysis | The (masked) prompt: system instructions + your question/event + masked schema/tool data | `copilot.conf [llm] base_url` — any OpenAI-compatible endpoint, incl. a self-hosted on-prem LLM (set masking to `airgapped` then) | HTTPS (HTTP allowed for on-prem) |
| **Failover LLM providers** (optional) | Same as above when the primary fails; periodic health probe | Same masked prompt; probe sends a minimal test request | `copilot.conf [llm_provider:<id>]` | HTTPS (HTTP allowed for on-prem) |
| **Embeddings endpoint** (optional, off by default) | Semantic KB retrieval | Knowledge-base chunk text and your question, masked per `[masking] mode` | `copilot.conf [embeddings]` | HTTPS (HTTP allowed for on-prem) |
| **RST License Server** (`license.reallysec.com`) | License activation + daily heartbeat | `license_id`, `app_id`, app/Splunk version, host fingerprints (salted SHA-256 of machine identifiers, or of a random host identifier generated and kept locally — never sent — on hosts without them; old and new value both sent during a fingerprint-format migration), Splunk server GUID, seat count in use (`seats_used`); daily revocation-list (CRL) download carrying only the held list's date. Not contacted for offline activation or without a license. Reallysec retains license data (incl. IP) up to 2 years after the license ends (LICENSE-COMMERCIAL.md 6.3). **No log/event content.** | `copilot.conf [license_server] url` | HTTPS |
| **GitHub Releases** (`github.com/Reallysec/RST-AI-Copilot-for-Splunk`) | Update check / download | Plain download requests; no customer data | `copilot.conf [update] release_base_url` (can point at an internal mirror; `enabled = 0` turns it off, as in the Splunkbase package) | HTTPS |
| **Notification channels** (optional) | Scheduled reports / alerts | Report/alert title, severity, summary lines, link. **Contains real values** (hosts, usernames, IPs) from your data and the AI's conclusions; see §4 *Scope* | Feishu, Slack, Teams, DingTalk, WeCom, generic webhook, SMTP email — configured in the UI | HTTPS / SMTP (STARTTLS, SSL or none) |
| **ServiceNow / Jira** (optional) | Open a ticket from an investigation or report | Ticket title, severity, investigation/report text. **Contains real values**; see §4 *Scope* | Ticketing settings (customer instance URL) | HTTPS |
| **Audit forwarding** (optional, Enterprise) | Copy audit events to a SIEM/SOAR | Audit metadata (same as §5) | `copilot.conf [audit_sinks]` syslog / webhook | syslog over TLS or plain TCP / webhook |
| **endoflife.date** (admin-triggered only) | OS EOL catalog sync (`bin/eol_sync.py`, run manually by an administrator; never automatic) | Plain download requests for the chosen products; no customer data | Run it or not — airgapped installs simply don't | HTTPS |
| **Threat-intel endpoint** (optional, off by default) | Indicator lookup by the agent | The raw indicator (IP, domain or hash) — **not masked** | Operator-configured URL template + host allowlist | HTTPS |

To run fully air-gapped: point `[llm] base_url` at an on-prem model, set
`[masking] mode = airgapped` only if that model is trusted, and rely on the
license server's offline grace (`offline_grace_days`, default and maximum 3 days).

---

## 3. What stays inside Splunk (local-only)

| Data | Where | Notes |
|---|---|---|
| LLM API key | `storage/passwords` | Encrypted at rest by Splunk; never returned in plaintext by the UI/API |
| License token, session secret, next-heartbeat timestamp | `storage/passwords` | Encrypted at rest; survives restarts |
| Conversation history (your question, generated SPL, confidence) | KV store `copilot_conversations` | Per-user; used for multi-turn refine + replay |
| Knowledge base documents (title, chunk text) | KV store `copilot_kb` | Uploaded runbooks/SOPs; used as retrieval context |
| Analysis archive (investigation / triage / readout results, real values; an investigation's original alert) | KV store `copilot_analysis` | Shared with the team, kept 30 days; the original alert is used only for follow-up questions and is not returned by the archive API |
| Audit trail (metadata only) | `rst_copilot_audit.log` → `_internal` index, `sourcetype=copilot:audit` | See §5 |

The public license-verification key in `app.conf [license]` is **not a secret**
(it ships to every install; the private key never leaves the license server).

---

## 4. Masking boundary (what is and isn't redacted)

Masking is applied **before** content is sent to the LLM. Mode comes from
`copilot.conf [masking] mode`, can be overridden per request from the UI, and an
admin can hard-pin it with the `RST_MASKING_MODE` environment variable.
Precedence: **env > per-request > conf > default (`cloud`)**.

### Modes

| Category | `cloud` (default, strongest) | `private` | `airgapped` |
|---|---|---|---|
| IPv4 | last octet → `x` (`/24`) | last two octets → `x.x` (`/16`) | unchanged |
| IPv6 | keep the `/64` → `2001:db8:1:2::x` | keep the `/48` → `2001:db8:1::x` | unchanged |
| Email | `***@domain` | `a***z@domain` | unchanged |
| Username | `a***z` (2 characters or fewer: `a*`) | `ab***z`; 4 characters or fewer as in `cloud` (`b***b`, `a*`) | unchanged |
| Passwords / tokens / API keys / Authorization / cookies | `[REDACTED]` | `[REDACTED]` | unchanged |
| Credit-card numbers (incl. spaced/dashed), SSN | `[CARD_REDACTED]` / `[SSN_REDACTED]` | redacted | unchanged |
| JWTs, long hex, SaaS keys (AWS/GitHub/Stripe/Slack/…) | redacted | redacted | unchanged |
| Phone numbers | redacted | redacted | unchanged |

Usernames are recognised by field name: `user`, `src_user`, `dest_user`,
`user_name`, `UserName`, `Account_Name`, `TargetUserName`, `SubjectUserName`,
`SamAccountName`, `acct`, `login`, `owner`, `account`, `UserId` / `user_id`,
`actor`, `principal` / `principalName`, `initiator` and any `*User` /
`*UserName` field. A value whose field is named by a sibling key
(`{"field": "user", "value": …}`, `subject_field` / `subject_value`) is masked
by that field too. In `private` and `airgapped` mode the prompt can carry
business context for an asset (name, criticality, category, department, owner);
the owner is a person and is masked like a username, and so is the name of a
user identity (its full name or email) (`airgapped` masks nothing).
A value masked in its field is then masked wherever else it
appears in the same payload, including `_raw` and file paths
(`C:\Users\j.chen\…`), and in a key that isn't a field name. Columns that a
`chart`, `timechart` or `xyseries` names after a field's values (`timechart
count by user`) are masked like that field. Emails and IPv4/IPv6 addresses
are also masked by pattern wherever they appear, in both modes: free text,
`_raw`, `url`, `dest`, or any other field. In free text, a username written as
`user=j.chen`, `user="j.chen"`, `username=`, `src_user=`, `account=` (any of
the username field names above) is masked too. Wildcards (`user=a*`) and
dashboard tokens (`$user$`) are left as they are. Other username forms masked
in text:
- `user:jchen`, `"user":"jchen"` and escaped `{\"user\":\"jchen\"}` (JSON
  inside a log string);
- Windows `Account Name:`, `User Name:`, `Target User Name:` and `Security ID:`.
  The value runs to the end of the line but stops before the next `Label:`,
  so a display name like `José García` is masked whole;
- XmlWinEventLog `<Data Name='TargetUserName' …>jchen</Data>`;
- `CORP\jchen` with any letter case (the domain is kept);
- the profile directory in `C:\Users\jchen\…`, `/home/jchen/…` and
  `/Users/jchen/…`.

Values glued to Chinese text (`源地址10.1.2.3的连接`) are masked too, and so
are accented names (`josé`, `müller_ü`), names in other scripts (`张三丰`) and
the full-width colon separator (`user：张三丰`). Emails with a non-ASCII local
part or domain (`josé@müller.de`, `张三@例子.公司`) and IPv4 addresses written in
full-width digits (`１０．１．２．３`) are masked; the placeholder restores the
original characters. Accounts such as `root` and `admin` are masked like any
other username, in both modes. A name that mixes scripts
(`Ivan_Петров`, `张三.li`) is masked whole when the parts are joined by `.`,
`_` or `-`.

When the agent drops the number from a short placeholder (`user=a*`
instead of `a*#1`), the search is refused rather than run as a wildcard over
every matching real name.

Values that name a state or a built-in account rather than a person are not
masked: `login=failed`, `account=disabled`, `owner=nobody`,
`Account Name: -`, `NT AUTHORITY\SYSTEM`, `NETWORK SERVICE`, `Users\Public`.
Neither is SPL such as `user=coalesce(…)` or `user!=src_user`, nor a
path like `logs\app.log`.

An address followed by one more number is masked as an address plus a port
(`10.1.2.3.443`). A longer dotted run, or one starting `1.3.6.` / `2.16.`, is
an OID or a version and is left alone. A plain four-part version such as
`1.0.0.0` is masked like an address.

Usernames written only in prose are masked in these log phrasings:
- sshd: `Accepted … for <u> from`, `Failed … for [invalid user] <u> from`,
  `Invalid user <u> from`, `session opened|closed for user <u>`, and the
  pam_unix `user <u>` / `by <u>(uid=…)` forms;
- sudo `sudo: <u> : TTY=…`;
- su `(to <u>)`, `(to x) <u> on`, `su: … for <u>`;
- Chinese labels before a Latin-script name (`用户j.chen在…`, `账户…`, `账号…`);
- service-account names anywhere as a whole word (`svc_*`, `svc-*`, `sa_*`,
  `sa-*`).

After `User ID=` / `UserID=` / `uid=` outside a connection string, a
capitalised name takes up to five more capitalised words, with particles such
as `van`, `de`, `la` between them (`John Doe`, `Mary Ann Van Der Berg Smith`,
`Ana de la Cruz`); a lowercase name stays one word. The name stops at status
words such as `Login`, `Failed`, `Status`, `Ok` (`userid=Bob Logged in` masks
only `Bob`); any other capitalised word right after a name is masked with it.

Not covered: a username in any other free prose (no field key and none of the
phrasings above, e.g. `jchen copied the file`), common names in LDAP DNs
(`CN=John Chen,OU=…`), and UNC path segments other than a `Users` / `home`
directory (`\\FS01\share\jchen`).

Credentials written in free text are replaced with `[REDACTED]` and can never
be restored. This covers, quoted or not:
- `password=…`, `passwd=`, `pass=`, `passphrase=`, `pwd=`;
- `token=`, `api_key=`/`apikey=`, `secret=`, `SECRET_KEY=`,
  `aws_secret_access_key=`, `PGPASSWORD=`, `credentials=`, `auth=`;
- `X-Api-Key: …`, `Authorization: Basic …`;
- the same keys inside another value (`url=…?password=…`,
  `connstr=…;Password=…;`) and URL-encoded (`password%3D…`);
- `--password=…` / `--password …`, mysql `-p…`, `curl -u user:pass`, and
  `scheme://user:pass@host` (the user part there is masked as a username).

The new key names apply to structured fields too. Left alone: keys that only
look like a credential name (`password_policy=`, `token_type=`, `pwdLastSet=`,
`bypass=`, `oauth=`) and prose such as `token: the next step`. Outside an
`Authorization` header, `bearer …` is redacted only when the token is 8+
characters and contains a digit or one of `+/=_.~-`.

A credential written without quotes is redacted up to the next `key=` /
`key:`, a `-flag`, a `|`, or the end of the line, so a password with spaces
(`Password=last one`) never leaks its tail. In a `;`-separated connection
string it runs to the next `;`. The trade-off is that ordinary words after a
credential on the same line may be redacted too.

`airgapped` performs **no redaction** — use it only when the LLM endpoint is a
fully on-prem/air-gapped model you control.

### Placeholders in `cloud` and `private` modes (Investigate / Triage / Explain / NL→SPL / Detection)

On these features, each distinct IP, username and email in a request gets a
numbered placeholder for that request: `10.10.20.x#1`, `10.10.20.x#2`,
`j***n#1`, `***@corp.com#1` (in `private`: `10.10.x.x#1`, `jc***n#1`). The
shape is the same as the table above; the number tells two hosts in one subnet
(or two users with the same initials) apart.
The model only ever sees placeholders. When the agent runs a search, the
placeholders in its SPL are swapped for the real values on the Splunk side
(as quoted string literals; only an IP address glued to the text before it,
as in `dest=x@<ip>` or `http://<ip>/`, goes in unquoted), and the read-only
guard checks the SPL that
actually runs, so a real value can't turn into a command. Results go back to
the model masked with the same placeholders.

If the model alters a placeholder (drops the `#1`, a dot, changes case), it is
restored only when exactly one value of the request has that shape
(`j***n` → the one user masked as `j.***n#1`); otherwise it is never guessed.
A placeholder carrying a number the request never gave that shape (`j***n#7`,
e.g. copied from an earlier request) is not mapped to this request's value.
The one-star masks of 1–2-character users and emails (`a*`, `j*@corp.com`) are
also ordinary Splunk wildcards, so without their number they are left as the
model's wildcard.
A search that still holds such a placeholder is refused instead of run,
because `*` in it would act as a Splunk wildcard on real data.

The placeholder ↔ value map exists only in memory for that one request. It is
not logged, audited, stored or sent to the LLM. The agent's tool process gets
it through a temporary file encrypted with a key that only exists in memory;
the file is deleted when the turn ends.

What you see in the UI and the analysis archive has the real values put back,
since it's your own data. The same goes for generated SPL (NL→SPL, detection
rules, hunting queries), which you can run as shown. Whenever that restored
content is sent to the model again, it is masked again first: field values in
earlier turns' SPL on a follow-up NL→SPL turn (and in the agent's session
memory), a generated query you ask to have explained, and the investigation
behind an incident report's executive summary. A correction you confirm is
stored with the plain masks (`j***n`), never real values. Phone numbers keep their
partial mask, and secrets stay `[REDACTED]`; neither can be restored.

A placeholder the model writes without its number (`j***n` instead of
`j***n#1`) is never guessed, even when only one value would fit. In text shown
to you it is marked `j***n [unresolved]` (`[未还原]` in Chinese); in a search
it stays as written and the agent's search is refused. A placeholder with its
own number repeated (`j***n#1#1`) is restored once; with different numbers
(`#1#2`) it is marked the same way. A search with a real value that has a
placeholder number attached (`user="j.chen#1"`) is refused.

In triage, a cluster's key values (the entity it groups by, such as a user,
and its signature) are masked by the field they come from, the same way as the
sample events, so a user that clusters an alert is never sent in clear.

Search results on the chat page are shown in clear. When they are sent on to
the model (explain these results, explain or investigate a row, send to
triage), each column is masked by the field it came from in that search's SPL:
`rename user AS who`, `eval who=user` and `stats values(user) AS users` are
masked as users, `rename password AS pw` is `[REDACTED]`. A column whose origin
the SPL doesn't show (a lookup's output, a `rex` group, `inputlookup`, `join`),
or any column when the SPL is missing, gets the strictest rule: a name-like
value is masked as a user even if it isn't one.
`airgapped` mode (no masking), and features not listed above, are unchanged.

### Scope: masking protects LLM egress only

The masking modes above govern what is sent to the **LLM** (and the embeddings
endpoint). They are not a data-loss control for the destinations you configure
yourself. Reports and conclusions shown in the UI, the search results on the
chat page (they run under your own Splunk session, like Splunk Search), the
analysis archive, exports and downloads contain the **real values**, and so
does what you send from them to your own notification channels (Slack, Teams,
Feishu, DingTalk, WeCom, webhook, email), ServiceNow / Jira tickets and ES
notable updates. Alert cards
and tickets still get a pattern-based pass on the way out (IPs and emails per
the masking mode), but usernames, hostnames and other report text go as
written. Point those channels only at destinations cleared for that data.

### Coverage boundary — IMPORTANT

- **Redacted** before sending: pasted raw events on **Explain / Triage /
  Investigate**, live **schema sample values**, and any data the agentic engine
  pulls via its read-only tools. On a **follow-up question** to an
  investigation (API `op=followup`), the earlier conclusion is masked with the
  same placeholders as the alert. A follow-up on an investigation run in
  `airgapped` mode is refused in `cloud` / `private` mode, because there is no
  masking record for its free text.
- **Partly masked:** the follow-up question itself. IPs, emails and secrets are
  masked by pattern, and any value already known from the alert or the earlier
  conclusion gets its placeholder; a username or hostname that appears only in
  the question is sent as typed.
- **Sent as typed (NOT auto-masked):** your **natural-language question** on the
  NL→SPL and Detection pages, and **knowledge-base reference text**. These are
  authored by the analyst, so the UI explicitly warns: *do not paste secrets,
  tokens, or credentials into the question box.* Pattern-based redaction still
  applies to event/sample data, not to free-form instructions you write.
- Masking is **pattern-based** and best-effort. It is designed to err toward
  over-masking, but no regex catches every PII variant; treat it as defense in
  depth, not a guarantee. For the strictest posture, run `airgapped` against an
  on-prem model so nothing leaves your network.

---

## 5. Audit trail

Every AI call writes **one structured JSON line** (metadata only) to
`$SPLUNK_HOME/var/log/splunk/rst_copilot_audit.log`, indexed as
`sourcetype=copilot:audit` in `_internal`:

```
operation, user, ts, engine (agentic|requests), model, masking_mode,
input_chars (length only), latency_ms, refused, confidence, severity,
thread_id, tools (bool), error (truncated) ...
```

It records **who/when/which-capability/which-model/which-masking-mode** — it
**never** records the raw event/question or the generated SPL/analysis. Log
rotates at 10 MB × 5 files. Auditing is fail-safe: it never blocks a request.

---

## 6. Data retention

| Data | Default retention | How to control |
|---|---|---|
| Conversation history (KV) | Indefinite until deleted | Users delete threads in the UI; admins can purge the `copilot_conversations` collection |
| Knowledge base (KV) | Indefinite until deleted | Delete docs in the UI; purge `copilot_kb` |
| Audit log (`_internal`) | Per your `_internal` index retention | Standard Splunk index retention policy |
| Credentials / license token (`storage/passwords`) | Until app removed / key rotated | Cleared on uninstall (see INSTALL.md) |

The app ships no scheduled deletion. If your policy requires bounded retention,
schedule a KV-store cleanup search, or remove the collections on a cadence.

---

## 7. Access control (least privilege)

- `copilot_use` — required to use the AI features. Granted to `role_copilot_user`
  (and `admin`).
- `copilot_admin` — required to change LLM settings and install/clear the license
  (the Settings and License write paths). Grant only to operators.

See `default/authorize.conf`. Assign `role_copilot_user` to analysts; reserve
`copilot_admin` for administrators.

---

## 8. Compliance posture checklist

- [x] Secrets stored encrypted (`storage/passwords`), never logged or echoed.
- [x] Sensitive event/sample data redacted before egress (3 modes, per-request override).
- [x] Audit trail is metadata-only.
- [x] Outbound endpoints are configurable; fully on-prem operation supported.
- [x] Capability-gated admin actions.
- [x] License verification is offline/cryptographic (RSA-PSS); fails closed.
- [ ] Sign a DPA with your LLM provider if you send production data to a hosted model.
- [ ] If regulated data may appear in events, prefer `private`/`airgapped` + on-prem LLM.

For the formal privacy statement see [PRIVACY.md](PRIVACY.md). For install/upgrade/
uninstall and least-privilege setup see [INSTALL.md](INSTALL.md).
