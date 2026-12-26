<p align="center">
  <img src=".github/assets/product-mark.svg" width="96" height="96" alt="RST AI Copilot for Splunk">
</p>

<h1 align="center">RST AI Copilot for Splunk®</h1>

<p align="center">
  <b>Ask your Splunk data in plain language.</b><br>
  A native Splunk app for security operations on the indexes you already have:<br>
  natural-language search, alert triage and investigation, deployable detection rules. Read-only, air-gap ready, every model call audited.
</p>

<p align="center">
  <a href="https://github.com/reallysec/RST-AI-Copilot-for-Splunk/releases"><img src="https://img.shields.io/github/v/release/reallysec/RST-AI-Copilot-for-Splunk?label=release&color=65A637" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-1BA9F5" alt="License: AGPL-3.0"></a>
  <img src="https://img.shields.io/badge/Splunk%20Enterprise-10.0%E2%80%9310.5-000000" alt="Splunk Enterprise 10.0-10.5">
  <img src="https://img.shields.io/badge/package-.spl-000000" alt="Splunk app package">
  <a href="https://reallysec.com/en/docs/splunk-ai-copilot"><img src="https://img.shields.io/badge/docs-reallysec.com-343741" alt="Documentation"></a>
</p>

<p align="center">
  <b>English</b> · <a href="README.zh-CN.md">简体中文</a> · <a href="https://reallysec.com/en/docs/splunk-ai-copilot">Docs</a> · <a href="https://github.com/reallysec/RST-AI-Copilot-for-Splunk/releases">Download</a> · <a href="https://github.com/reallysec/RST-AI-Copilot-for-Splunk/issues">Report an issue</a>
</p>

<p align="center">
  <img src=".github/assets/chat-result.en.png" alt="Ask a question, get the SPL and the result table" width="92%">
</p>

## Why RST AI Copilot for Splunk

- **Runs inside the Splunk you already have.** A native app (`.spl`) on the search head — no sidecar, no new data store, no extra search engine. It reads your existing indexes and writes only its own KV store collections and a `copilot:audit` sourcetype.
- **Read-only by design.** Every generated search is validated as read-only before it runs, and an index allowlist bounds what the model may query.
- **Your data stays in your network.** Field masking runs before anything reaches the model. Point it at Volcengine Ark, any OpenAI-compatible endpoint, or a self-hosted vLLM / Ollama for fully air-gapped operation.
- **Every step is accountable.** Each model call is a metadata-only audit event, indexed natively at `index=_internal sourcetype=copilot:audit` — never the prompt body.

## Quick start

You need Splunk Enterprise 10.0–10.5 on the search head (10.2+ with Python 3.13 to get the agentic engine, automatic fallback below that), the `admin_all_objects` capability to install, and an OpenAI-compatible LLM endpoint the search head can reach ([full requirements](https://reallysec.com/en/docs/splunk-ai-copilot/install/requirements)). Splunk Cloud is not supported yet: the in-app online update would not pass Cloud vetting.

Each release on [Releases](https://github.com/reallysec/RST-AI-Copilot-for-Splunk/releases) carries these packages of the same version:

| Package | Use it for |
|---|---|
| `RST-AI-Copilot-for-Splunk-<version>-selfcontained.spl` | Splunk Enterprise on your own Linux x86_64 servers (recommended). Includes the agentic engine and bundles x86_64 Linux native libraries. |
| `RST-AI-Copilot-for-Splunk-<version>-fallback.spl` | Splunk Enterprise on Windows or ARM (aarch64) search heads, or where compiled components are not allowed. Pure Python. |
| `RST-AI-Copilot-for-Splunk-<version>-splunkbase.spl` | The fallback package as listed on Splunkbase: the in-app update is off and Splunk offers new versions under **Manage Apps**. |

Install it in Splunk Web (**Apps → Manage Apps → Install app from file**) and restart, or on the search head:

```bash
sha256sum -c RST-AI-Copilot-for-Splunk-<version>-selfcontained.spl.sha256
tar xzf RST-AI-Copilot-for-Splunk-<version>-selfcontained.spl -C $SPLUNK_HOME/etc/apps/
$SPLUNK_HOME/bin/splunk restart
```

Installing asks nothing; there is no file to edit. Open the app, go to **Settings → AI settings**, add your LLM endpoint and key, and confirm the index allowlist. Licence, channels and threat intel are also set in the app, and take effect without a restart. The home page carries a first-run checklist and one-click demo data.

No registration or activation is needed. The Enterprise edition uses the same package: activating a license under **Settings → License** unlocks it in place, with no reinstall and no data migration. To run open source code only, build the app from this repository; see [CONTRIBUTING](CONTRIBUTING.md).

## Features

Everything below is open source, with no limit on users, searches, alerts or model calls. You bring your own model.

- **NL → SPL**: natural language to read-only SPL, with dry run, result and aggregation tables, and multi-turn follow-ups. On the agentic engine it probes the real schema and self-verifies the query before answering.
- **Log explain**: one raw event → log type, key fields, indicators, severity and next steps.
- **Field dictionary**: drill index → sourcetype → field with coverage, cardinality and sample values, read from live Splunk metadata.
- **Context for the model**: runbook / SOP knowledge base (RAG), Splunk's own saved searches, lookups, macros and data models synced in as RAG, and a solutions library of verified queries, so generated SPL uses your real names.
- **ATT&CK coverage heatmap**: deployed rules and ES correlation searches mapped onto the ATT&CK matrix.
- **Alert triage**: clusters by signature and entity, with model-scored severity and false-positive verdicts; can run automatically.
- **Alert investigation**: one pass over the alert and its evidence, giving a timeline, a MITRE ATT&CK attack chain, affected assets and actions.
- **Detection rules**: intent → a deployable scheduled saved search with trigger and notable action.
- **Noise reduction and reports**: false-positive rate per rule with suggested fixes; reports generated by hand and archived.
- **Platform health**: a check-up of the Splunk deployment with an AI reading, and an SPL performance advisor.
- **Privacy controls**: field masking — `cloud` / `private` / `airgapped` — redacts IPs, emails, secrets and PII before anything reaches the model.
- **Data onboarding assistant**: raw samples → generated `props.conf` / `transforms.conf` with dry-run coverage on real data.
- **Search-bar commands**: `| copilot "question"` generates and runs read-only SPL; `| splexplain` explains a query and proposes a rewrite.
- **Team and trust**: three-tier RBAC (viewer / analyst / admin) with capability-gated writes, a native audit trail, and multi-turn conversation history in the KV store.

<table>
  <tr>
    <td><img src=".github/assets/posture.en.png" alt="Security posture and ATT&CK coverage"></td>
    <td><img src=".github/assets/baseline.en.png" alt="Baseline checks"></td>
  </tr>
</table>

## Enterprise

For teams that want the AI to do more of the work, or need it to fit the company's systems:

| | Open source | Enterprise |
|---|:---:|:---:|
| Everything under [Features](#features) | ✅ | ✅ |
| **Autonomous investigation**: the AI runs its own searches over several rounds | — | ✅ |
| **Incident reports**, **scheduled reports** with automatic delivery | — | ✅ |
| **Splunk ES write-back**, **ticketing** (ServiceNow / Jira, Beta), **MCP server** | — | ✅ |
| **Audit forwarding** to a SIEM, **automatic model failover** | — | ✅ |
| **Offline license activation** | — | ✅ |
| Price | Free | US$4,800 per year for each search head or search head cluster |
| License | AGPL-3.0 | Commercial, no AGPL obligations |

The official packages already contain the encrypted Enterprise modules, locked. [Start a 14-day trial](https://reallysec.com/en/products/splunk-ai-copilot/trial) · [Compare editions](EDITIONS.md)

<table>
  <tr>
    <td><img src=".github/assets/triage-result-table.en.png" alt="Batch triage queue"></td>
    <td><img src=".github/assets/rules-result.en.png" alt="Generated detection rule"></td>
  </tr>
</table>

<p align="center">
  <img src=".github/assets/investigate-report.en.png" alt="Alert investigation report" width="92%">
</p>

**Beta:** ticketing and Slack / Teams channels have so far been verified only against local stub endpoints, not against real ServiceNow, Jira, Slack or Teams.

**Our commitment:** a feature that is open source will not move to Enterprise, and the open source edition will not get limits on users, searches, alerts or model calls. [Full text](EDITIONS.md#open-source-commitment)

## Data boundary

- The app runs inside Splunk. Ingress is Splunk Web; egress is the LLM endpoint you configure, plus `license.reallysec.com` when an Enterprise license is activated online.
- Every generated search is read-only and bounded by the index allowlist.
- Field masking runs before anything reaches the model; in `airgapped` mode nothing leaves the instance.
- Every model call is an audit event (`index=_internal sourcetype=copilot:audit`) carrying metadata only — never the prompt body — and can be forwarded to a SIEM (Enterprise).

## Supported versions

| Component | Supported |
|---|---|
| Splunk | Splunk Enterprise 10.0–10.5. The agentic engine needs 10.2+ with Python 3.13; below that a fully functional `requests` engine is used automatically. Tested on Splunk Enterprise 10.4.1, Python 3.13, RHEL 8 |
| Platform | The `selfcontained` package is Linux x86_64 only (bundles x86_64 native libraries); on Windows or ARM (aarch64), and for Splunkbase, use the `fallback` package |
| Splunk Free | Open source features only. Enterprise features do not work: Splunk Free has no login, so scheduled jobs get no session key and the license heartbeat, scheduled reports and notifications never run |
| LLM endpoint | Volcengine Ark, any OpenAI-compatible API, self-hosted vLLM / Ollama |
| Install | Search head with the `admin_all_objects` capability |

## Support

- **Questions and bugs**: open an [issue](https://github.com/reallysec/RST-AI-Copilot-for-Splunk/issues). See [SUPPORT](SUPPORT.md) for where to ask what.
- **Security vulnerabilities**: do not open a public issue; follow the [security policy](SECURITY.md).
- **Contributing**: see the [contributing guide](CONTRIBUTING.md).

## License

The code in this repository is licensed under the [GNU AGPL-3.0](LICENSE) (AGPL-3.0-only), with an additional permission in [NOTICE](NOTICE) to combine it with Splunk software and SDKs. The Enterprise modules in the official packages are not open source; they are covered by the [commercial license](LICENSE-COMMERCIAL.md), which also lets paying customers use the core without the AGPL's obligations. Third-party components are listed in THIRD-PARTY-NOTICES inside the package. "RST", "Reallysec", "斯普朗克" and the product logos are [trademarks](TRADEMARKS.md).

Splunk® is a registered trademark of Splunk LLC (a Cisco company) in the United States and other countries. RST AI Copilot for Splunk is a third-party app, not affiliated with, sponsored by, or endorsed by Splunk LLC or Cisco.

© Anhui Reallysec Information Technology Ltd.
