# Install, Upgrade, Uninstall & Troubleshooting — RST AI Copilot for Splunk

Applies to v2.0.x. See also [COMPLIANCE.md](COMPLIANCE.md) and [PRIVACY.md](PRIVACY.md).

---

## 1. Prerequisites

- Splunk Enterprise **10.0–10.6** (the range declared in `app.manifest`; the
  `requests` engine works on all of them). The **agentic engine** (autonomous
  schema probing + SPL self-verification) additionally needs Splunk **10.2+ with
  Python 3.13** and the vendored stack present (see §3). Tested configurations:
  Splunk Enterprise 10.4.1 and 10.6.2, Python 3.13, RHEL 8. Other versions in the range are
  expected to work but have not been tested.
- The **selfcontained** package supports **Linux x86_64 only**: it bundles
  x86_64 Linux native libraries (compiled `.so` wheels). On Windows or ARM
  (aarch64) search heads, and for Splunkbase, install the **fallback** package.
- **Splunk Free** runs the open source features only. Enterprise features do not work
  on Splunk Free: Free has no login, so the app's scheduled jobs get no session
  key, and the license heartbeat, scheduled reports and notifications never run.
- An LLM API key for an OpenAI-compatible endpoint (none is preconfigured; see §2).
- Outbound network access from the search head to the LLM endpoint (HTTPS
  recommended; plain HTTP is accepted, e.g. for an on-prem model server) and,
  for licensing, HTTPS to `license.reallysec.com` — unless you run fully
  on-prem (§6).
- A valid license public key in `default/app.conf [license]` (ships with the app)
  and an issued license to install (§4).
- A standalone search head, or a search head cluster with the app pushed from
  the deployer (`etc/shcluster/apps` + `apply shcluster-bundle`). An SHC needs
  2.0.11 or later for licensing; see §4.1.

---

## 2. Install

**UI:** Apps → Manage Apps → Install app from file → upload the `.spl` → restart.

**CLI:**
```
$SPLUNK_HOME/bin/splunk install app RST-AI-Copilot-for-Splunk-<version>.spl
$SPLUNK_HOME/bin/splunk restart
```

Or unpack the package into `$SPLUNK_HOME/etc/apps/` and restart.

Installing asks nothing and needs no file edits. Open the app afterwards: until
the LLM is configured, administrators see an initial-setup checklist on the home
page, and AI features answer with a "not configured" hint that links to the page
to fill in, rather than failing.

### Configure the LLM

Set it on the **AI settings** page (requires `copilot_admin`): endpoint, model
and API key. Saving takes effect on the next request; no restart. The key is
stored encrypted in `storage/passwords` and survives restarts and upgrades.

For scripted or fleet installs you can still pre-seed
`$SPLUNK_HOME/etc/apps/rst_splunk_ai_copilot/local/copilot.conf`:

```ini
[llm]
base_url = https://api.openai.com/v1
model = gpt-4o-mini
api_key = <YOUR_KEY>

[masking]
mode = cloud           ; cloud | private | airgapped
```

The app ships with no endpoint configured. Any OpenAI-compatible endpoint
works, for example: OpenAI `https://api.openai.com/v1`, an Azure
OpenAI-compatible `/v1` endpoint, DeepSeek `https://api.deepseek.com/v1`,
Volcengine Ark `https://ark.cn-beijing.volces.com/api/v3`, or self-hosted
vLLM / Ollama `http://host:port/v1`.

API-key precedence: env `RST_COPILOT_LLM_API_KEY` → `storage/passwords` (set via
Settings, encrypted) → `copilot.conf`. Prefer the Settings page so the key is
encrypted at rest. Use **Test connection** on the AI settings page to validate.

### Other connections

All optional, all saved in the app and applied without a restart:

| Connection | Page |
|---|---|
| License | **License** (none = open source edition) |
| Feishu / email / webhook notifications, ticketing | **Outbound channels** |
| Audit forwarding (syslog / webhook) | **Outbound channels → Audit forwarding** |
| Threat-intel lookup (endpoint, allowed hosts, API key) | **Outbound channels → Threat intel** |
| Embeddings for the knowledge base | **AI settings** |

---

## 3. Enable the agentic engine (optional)

The Settings page shows which engine is active. If it says **"Requests fallback"**,
the reason is displayed (`python_too_old` / `splunklib_ai_missing` / `import_error`).
To enable the agentic engine, the vendored stack must be present in `bin/lib/`:

- **Self-contained package:** install a `.spl` built with `-Vendor` (the agentic
  stack is baked in). Nothing else to do.
- **Host-side vendoring:** on a Splunk 10.2+ host, run
  `SPLUNK_HOME=/opt/splunk bash scripts/vendor_agentic.sh` and restart.
- **Fallback:** do nothing — the app runs the `requests` engine (fully functional,
  minus autonomous probing).

See the README "Distribution & AppInspect" section for which package to ship where.

---

## 4. Install a license

A license is optional: without one the app runs as the free open source edition,
and Enterprise features say so instead of failing. Activate one on the **License**
page (requires `copilot_admin`) or via REST. `accepted_terms` is the version of the
[Commercial License Agreement](../LICENSE-COMMERCIAL.md) you agree to:

```
curl -k -u admin:<pw> -X POST \
  https://localhost:8089/servicesNS/nobody/rst_splunk_ai_copilot/admin/copilot_lic \
  --data-urlencode name=license --data-urlencode op=activate \
  --data-urlencode license_key=<TOKEN> \
  --data-urlencode accepted_terms=2.0 -d output_mode=json
```

The License page shows status: installed/valid, license id/type, days remaining,
days since last server contact, offline-grace status, and revocation. When the
license server is unreachable the app keeps working through the offline grace
window (`copilot.conf [license_server] offline_grace_days`, default 3 and at
most 3), then fails closed. A reply the app cannot verify (no valid signed
receipt from the license server) counts as unreachable.

### 4.1 Search head cluster

License data lives in `storage/passwords`, which the cluster replicates to every
member. From 2.0.11 each member keeps its own license state (session, feature
keyring, last contact, clock check) under a name suffixed with its server GUID,
so members no longer overwrite each other. A license is still bound to a host
fingerprint, so how you license the cluster depends on the mode:

**Online (recommended).** One Enterprise license whose node limit (`max_nodes`)
covers every member. An Enterprise license covers one node by default: tell sales
the member count before you buy, and the license is issued for that many nodes at
the same price. Install it once, on any member.
The key replicates, and each member then activates with the license server as
its own node, with its own fingerprint, within one tick (about 5 minutes). Each
member must reach `license.reallysec.com`. The license server shows one node
per member. A license with a lower node limit unlocks only the first members that
activate; the others get "activation limit reached" and stay on the open-source
edition.

**Offline (air-gapped).** An offline license is bound to one fingerprint, so each
member needs its own:

1. On each member, open **License → Offline** and copy that member's host
   fingerprint (open the member's own Splunk Web, not the cluster's load
   balancer).
2. Request one offline license per fingerprint from sales.
3. On each member's own Splunk Web, import that member's license. It is stored
   for that member only (`rst_copilot_license_key.<server GUID>`), so importing
   on one member does not replace another member's license. The Offline tab
   lists every member's offline license.

A member that reads a license bound to another host shows "Offline license is
bound to another host" and its paid features stay locked. When you add a member,
issue a license for its fingerprint and import it on that member.

Other notes:

- **Deactivate** on a member removes that member's offline license if it has
  one; otherwise it removes the shared online license, for the whole cluster.
- A member's own offline license takes precedence over the shared online one.
  To move a member from offline to online, deactivate on that member first.
- Upgrading a cluster from 2.0.10 or earlier: members pick up their old last
  contact and revocation state on first use and move it to their own name. Each
  member activates again as its own node on its first tick (about 5 minutes), so
  sealed features can be locked briefly after the upgrade. An offline license
  installed on 2.0.10 or earlier sits in the shared slot and is valid only on
  the member it was issued for; import each other member's own license after
  upgrading.
- **Pushing a new version** with `splunk apply shcluster-bundle`: the members
  did not do a rolling restart on their own in our tests, and splunkd keeps
  reusing its Python handler processes, so members can go on running the old
  code. Run `splunk rolling-restart shcluster-members` (or restart each
  member) after the push. Files that an earlier version shipped and the new one
  dropped stay in the app directory on the members; they are not loaded and are
  harmless.
- A member refused because the license's node limit is used up shows "License
  node limit reached" (2.0.12 and later; earlier versions called it a lost
  connection to the license server).
- Before 2.0.11 all members of an online cluster counted as one node. Now each
  member is a node, and members beyond the license's `max_nodes` are refused
  and lock once their offline grace runs out, which can be right after the
  upgrade. Check `max_nodes` against the member count, and ask sales to raise it,
  before upgrading.

### 4.2 Running Splunk in Docker

A license is bound to the host fingerprint, which is derived from
`/etc/machine-id` (or `/sys/class/dmi/id/product_uuid`), the MAC address (only
when there is no machine-id, see below), and the Splunk instance GUID
(`$SPLUNK_HOME/etc/instance.cfg`). The official `splunk/splunk` image ships an
**empty** `/etc/machine-id`, and the container usually has no usable MAC.

- **2.0.11 and later:** activation no longer fails there. With neither a
  machine-id nor a MAC, the app creates a random host id once and keeps it in
  `$SPLUNK_HOME/etc/apps/rst_splunk_ai_copilot/local/rstlic_host_id` (mode
  0600). That id, and so the fingerprint, changes if the app is removed and
  installed again or the `/opt/splunk/etc` volume is replaced; copying
  `/opt/splunk/etc` to another container copies the binding. If the file is
  corrupt or cannot be written, activation fails closed rather than making up a
  new id.
- **2.0.10 and earlier:** activation fails with *"This host has no readable
  hardware fingerprint"* until the container has a machine-id.

Either way, a fixed machine-id is the reliable setup: give the container one
and keep `/opt/splunk/etc` on a persistent volume (Splunk's own Docker docs
require that anyway):

1. Create the ID file once on the Docker host and keep it (back it up):
   - **Linux host:** reuse the host's own `/etc/machine-id`, or create a dedicated one.
   - **Docker Desktop (Windows / macOS):** create a file with 32 lowercase hex
     characters. macOS / Git Bash:
     `python -c "import uuid; print(uuid.uuid4().hex)" > splunk-machine-id`.
     PowerShell:
     `python -c "import uuid; print(uuid.uuid4().hex)" | Out-File -Encoding ascii splunk-machine-id`.
     Do **not** use `>` in Windows PowerShell 5.1: it writes UTF-16, which the
     app cannot read.
2. Mount it read-only over `/etc/machine-id`, next to a named volume for
   `/opt/splunk/etc`:

   ```
   docker run -d --name splunk \
     -v /srv/splunk/machine-id:/etc/machine-id:ro \
     -v splunk-etc:/opt/splunk/etc ... splunk/splunk:latest
   ```

   docker-compose:

   ```yaml
   services:
     splunk:
       image: splunk/splunk:latest
       volumes:
         - ./splunk-machine-id:/etc/machine-id:ro
         - splunk-etc:/opt/splunk/etc
   volumes:
     splunk-etc:
   ```

Alternative: let a running Splunk container generate the ID once, save it on
the host, then mount that file as above for every later container:
`docker exec splunk sh -c 'od -An -N16 -tx1 /dev/urandom | tr -d " \n"' > splunk-machine-id`
(in PowerShell, replace `>` with `| Out-File -Encoding ascii` as above).
Writing `/etc/machine-id` inside a container without a
mount does **not** survive recreating the container.

**Keep the same file.** `docker restart` keeps the fingerprint. Recreating the
container (`docker rm` + `docker run`, `docker compose up` after an image
upgrade) keeps it **only** if the same file is mounted again **and** the same
`/opt/splunk/etc` volume is reused. From 2.0.11 the MAC counts only when there
is no machine-id: with the machine-id mounted, a changing container MAC does not
matter. Without a machine-id, if the container can read a real MAC (host
networking, or an image with network tools), the fingerprint depends on it: pin
it with `--mac-address` (compose: `mac_address:`), or use host networking every
time. (2.0.10 and earlier always included a readable MAC, machine-id or not.)
Lose any of these and the fingerprint changes: re-activate online, or ask
support to rebind the license.

A host activated on 2.0.10 or earlier keeps its old (recipe v1) binding after
the upgrade, so nothing has to be re-activated. From 2.0.12 an online install
asks the license server to move it to the current recipe at the next license
tick (about 5 minutes), within the same node.

To check, open the **License** page: the *Host fingerprint* card shows the
value this container computes. It must stay the same across restarts and
upgrades.

---

## 5. Least-privilege access

Two capabilities gate the app (`default/authorize.conf`):

| Capability | Grants | Assign to |
|---|---|---|
| `copilot_use` | Use all AI features (NL→SPL, explain, triage, investigate, detection, field dict, KB, conversations) | analysts (`role_copilot_user`) |
| `copilot_admin` | Change LLM settings; install/clear the license | administrators only |

Assign `role_copilot_user` to analysts; do **not** grant `copilot_admin` broadly —
it controls the API key and license. The masking mode can be hard-pinned by an
admin with the `RST_MASKING_MODE` environment variable so the per-request UI
toggle cannot loosen it.

---

## 6. Air-gapped / no-egress operation

1. Point `[llm] base_url` at an on-prem OpenAI-compatible model.
2. Set `[masking] mode` to `private` (or `airgapped` only if the model is fully
   trusted/local).
3. Rely on the license offline grace, or arrange an offline license
   (`rstlic issue-offline`) bound to the host fingerprint.

No data then leaves your network.

---

## 7. Upgrade

**Online (Splunk Enterprise):** as an admin, open **Settings → Version**. The app
reads the signed update manifest from the public GitHub Release and, when a newer
version exists, **Update to X** downloads the package for your build, checks its
signature, size and SHA-256, backs up the installed app to
`$SPLUNK_HOME/var/run/rst_splunk_ai_copilot/update/`, and installs it. Then
**Restart Splunk now**. To roll back, upload the backup `.spl` from Manage Apps.
The admin needs Splunk's `install_apps` / `edit_local_apps` and `restart_splunkd`
capabilities (the built-in `admin` role has them). If Splunk cannot reach
GitHub, point `[update] release_base_url` in `copilot.conf` at an internal copy
of the Releases; the signature still decides what installs. Search head
cluster members cannot install from a file: update through the deployer
(see §4.1). Splunk Cloud is not supported yet
(the in-app online update would not pass Cloud vetting).
The Splunkbase package has the in-app update turned off
(`[update] enabled = 0`): Splunk shows new versions under **Manage Apps**, so
update it there. Set `enabled = 0` in `local/copilot.conf` to turn the in-app
update off on a GitHub install too. `enabled = 1` there turns it back on in the
Splunkbase package, and the next in-app update then installs the GitHub package,
which leaves the Splunkbase update channel.

**Manually:** install the new `.spl` over the existing app (UI or `splunk install app ... `)
and restart. Your `local/` config, `storage/passwords` credentials, the installed
license, and KV-store data (conversations, KB) are preserved across upgrades —
only `default/` and `bin/` are replaced. Hard-refresh the browser (Ctrl+Shift+R)
once to pick up new static assets.

**One-time manual upgrade from 2.0.13 or earlier:** the release packages were
renamed to `RST-AI-Copilot-for-Splunk-<version>-<variant>.spl`. Versions 2.0.13
and earlier still look for the old file name, so their in-app update to the
next version fails once (the download returns HTTP 404). Download
`RST-AI-Copilot-for-Splunk-<version>-selfcontained.spl` (or `-fallback.spl`, the
same variant you run now) from the
[Reallysec/RST-AI-Copilot-for-Splunk Releases](https://github.com/Reallysec/RST-AI-Copilot-for-Splunk/releases),
then install it in Splunk Web via **Apps → Manage Apps → Install app from file**
with **Upgrade app** checked (or `POST /services/apps/local` with `update=true`),
and restart. The app id `rst_splunk_ai_copilot` is unchanged, so the license,
data and settings are kept. Later updates work online again.

---

## 8. Uninstall & data cleanup

> **Roll back changes in other apps first.** Uninstalling does **not** restore
> scheduled searches in other apps that this app changed, including ES
> correlation searches:
> - rules changed from **Triage → Noise reduction** (use **Revert** there);
> - saved searches rewritten by the SPL performance advisor on **Platform
>   health** (use **Revert** there).
>
> Also check `props.conf` / `transforms.conf` written into other apps from
> **Data onboarding** (use **Roll back** there) and searches saved or deployed
> from the app into the `search` app. The revert actions and their backups belong
> to this app, so once it is removed there is no one-click revert. Roll back in
> the app, then uninstall.

1. Remove the app:
   ```
   $SPLUNK_HOME/bin/splunk remove app rst_splunk_ai_copilot
   ```
   or delete `$SPLUNK_HOME/etc/apps/rst_splunk_ai_copilot/` and restart.
2. (Optional) Purge locally stored data:
   - KV collections (all declared in `default/collections.conf`; delete each via
     REST `storage/collections/data/<collection>`):
     `copilot_conversations`, `copilot_favorites`, `copilot_kb`,
     `copilot_triage_results`, `copilot_assets`, `copilot_identities`,
     `copilot_reports`, `copilot_notify_config`, `copilot_notify_leases`,
     `copilot_notify_deliveries`, `copilot_analysis`, `copilot_llm_health`,
     `copilot_baseline_rules`, `copilot_baseline_results`,
     `copilot_baseline_runs`, `copilot_eol_catalog`, `copilot_state`,
     `copilot_tickets`, `copilot_solutions`.
   - Stored credentials under `storage/passwords` for this app (LLM key, license
     token/secret).
   - Audit events are in `_internal` and age out per that index's retention.

---

## 9. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Settings shows "Requests fallback" | agentic stack not present / wrong Python | Check the displayed reason; vendor the stack (§3) on Splunk 10.2+/py3.13; on Windows/ARM use the fallback package |
| Enterprise features stop, heartbeat / scheduled reports / notifications never run | Splunk Free (no login → scheduled jobs get no session key) | Enterprise features need a Splunk Enterprise license (§1) |
| "API key not configured" / 401 | key missing or wrong | Set it on Settings; **Test connection** |
| `llm_error: ... 429 / rate limit` | provider throttling | The client auto-retries (1/2/4s); wait and retry. Repeated failures open the circuit breaker for ~30s |
| "…已暂时熔断 / circuit open" | ≥3 consecutive backend failures | Backend/Network down; resolves automatically ~30s after recovery |
| `llm_error: transport error / timed out` | endpoint unreachable / slow | Check egress to `base_url`; raise `[llm] timeout_seconds` |
| License page shows invalid/expired | wrong/expired token or key mismatch | Re-install a valid license; ensure `app.conf [license] public_key_pem` matches the issuing server |
| AI output leaks a value you expected masked | data was in a free-form field (question/KB) which is sent as typed, or pattern missed it | Use `private`/`airgapped`; never paste secrets into the question box (see COMPLIANCE §4) |
| No audit events | log handler couldn't open the file | Check `$SPLUNK_HOME/var/log/splunk/rst_copilot_audit.log` perms; events index to `_internal` |

Diagnostics: the **Settings** page surfaces the live engine + reason; the
**License** page surfaces license status; the audit trail
(`index=_internal sourcetype=copilot:audit`) shows per-call engine/model/masking/
latency/refused.
