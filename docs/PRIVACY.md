# Privacy Policy — RST AI Copilot for Splunk

_Last updated: 2026-12-26. Author: Anhui Reallysec Information Technology Ltd._

This policy explains how the RST AI Copilot for Splunk app ("the app") processes data
when installed in your Splunk environment. The app runs inside your Splunk
instance; Reallysec does not operate it on your behalf and does not receive your
log data.

## 1. Data the app processes

- **Content you submit to AI features** — natural-language questions, pasted log
  events, alerts, and any knowledge-base documents you upload. This is processed
  to produce SPL, explanations, triage, investigations, and detection rules.
- **Live Splunk metadata** — index/sourcetype/field names and sample values the
  app reads (read-only) to ground its output.
- **Operational metadata** — timestamps, the calling user, model name, latency,
  masking mode, and pass/refuse status (the audit trail).

## 2. Where data goes

In normal operation the app transmits data to two endpoints, both configurable
by your administrator. The license server is reached over HTTPS. The LLM
endpoint is whatever URL your administrator sets: hosted providers use HTTPS
(certificates verified), and plain HTTP is also accepted so an on-prem/internal
model server can be used — the app does not force HTTPS on LLM or embeddings
endpoints, so use HTTPS for any endpoint reached over an untrusted network:

- **The configured LLM provider** (none by default; your administrator sets it). The app sends the
  prompt needed to fulfil your request. Sensitive event/sample data is **redacted
  before transmission** according to the masking mode; see
  [COMPLIANCE.md](COMPLIANCE.md) §4. Your typed instructions and knowledge-base
  text are sent as written — do not include secrets in them.
- **The RST License Server** (`license.reallysec.com`) for license activation and
  a periodic heartbeat. This transmits your license identifier, app and Splunk
  versions, salted host fingerprints (hashes of machine identifiers, or, on a
  host that has none, of a random host identifier the app generates and keeps
  locally and never sends; during a move to a newer fingerprint format both the
  old and the new value may be sent), the Splunk server GUID, and the number of
  seats in use. It does **not**
  transmit your log data, events, questions, or AI output. About once a day the
  app also downloads the server's list of revoked licenses (the request carries
  only the date of the list it already holds). Offline activation contacts
  neither, and without a license the app does not contact the license server.
  The license server sees the requesting IP address, as any HTTPS server does.

Optional destinations, used only if your administrator configures them: failover
LLM and embeddings endpoints, notification channels (Feishu, Slack, Teams,
DingTalk, WeCom, webhook, email), ServiceNow/Jira, audit forwarding (syslog or
webhook), and a threat-intel lookup endpoint (which receives the raw indicator,
unmasked). Masking applies to what is sent to the LLM; reports sent to your
notification channels and tickets contain the real values from your data. The update check downloads from GitHub Releases and sends no customer
data. The OS end-of-life catalog sync (`bin/eol_sync.py`) contacts
`endoflife.date` only when an administrator runs it manually; it downloads
public lifecycle data and sends no customer data. See
[COMPLIANCE.md](COMPLIANCE.md) §2.

You may point the LLM endpoint at a self-hosted/on-prem model and operate the app
without any third-party data egress.

## 3. Data stored locally

API keys and the license token are stored encrypted in Splunk's
`storage/passwords`. Conversation history and uploaded knowledge-base documents
are stored in the Splunk KV store within your environment. None of this is sent
to Reallysec.

## 4. What Reallysec receives

Only the license activation/heartbeat described above. Reallysec does not receive
your events, questions, generated SPL, or analysis. Reallysec keeps license data
(including IP addresses) while your license is active and for up to two years
after it ends, unless the law requires longer, then deletes or anonymizes it.
See [LICENSE-COMMERCIAL.md](../LICENSE-COMMERCIAL.md) Section 6 and https://reallysec.com/en/privacy-policy.

## 5. Retention and deletion

You control retention. Conversation threads and knowledge-base documents can be
deleted from the UI; uninstalling the app and removing its KV collections and
stored credentials erases locally held data. See [INSTALL.md](INSTALL.md).

## 6. Security

Secrets are encrypted at rest, admin actions are capability-gated, sensitive data
is redacted before egress, and license verification is cryptographic (RSA-PSS) and
fails closed. Full posture in [COMPLIANCE.md](COMPLIANCE.md).

## 7. Contact

Anhui Reallysec Information Technology Ltd. — support@reallysec.com
