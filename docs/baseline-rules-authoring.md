# Authoring baseline compliance rules

The compliance baseline evaluates host configuration against a set of rules and
produces per-host verdicts (`pass` / `fail` / `error` / `manual_review`) plus a
compliance score. Unlike the Elastic sister app (which pre-collects osquery),
**each rule carries its own SPL `collect_query`** that the engine runs once and
groups by host. Rules are stored in the `copilot_baseline_rules` KV collection;
the shipped starter pack is `bin/baseline_rules_cis.json` (import it from the
Baseline page → "载入 CIS 起步规则集", or POST `op=import_defaults`).

This guide is for writing new rules.

---

## Rule shape

```json
{
  "rule_id": "CIS-L-2.2.1-telnet",
  "title": "Telnet 服务未监听 (23/tcp)",
  "category": "network_services",
  "platform": "linux",
  "severity": "high",
  "judge": { "operator": "expect_empty", "field": "dest_port" },
  "collect": {
    "query": "| tstats latest(Ports.dest_port) as dest_port from datamodel=Endpoint.Ports where Ports.transport=tcp Ports.dest_port=23 by Ports.dest | rename Ports.dest as dest",
    "coverage_query": "| tstats count from datamodel=Endpoint.Ports by Ports.dest | rename Ports.dest as dest",
    "query_name": "CIS-L-2.2.1-telnet"
  },
  "standard_refs": ["CIS Distribution Independent Linux 2.2.1"],
  "remediation_template": "…",
  "enabled": true
}
```

| Field | Meaning |
|-------|---------|
| `platform` | `linux` or `windows`: the rule is skipped on hosts whose CIM Compute_Inventory OS is the other one. Hosts missing from the inventory, and rules with any other value, run everywhere. |
| `judge.operator` | `expect_empty` / `expect_nonempty` / `eol` (see below). |
| `judge.field` | The column your `collect.query` projects that the operator inspects. |
| `collect.query` | The SPL that gathers evidence for **all hosts at once**. |
| `collect.coverage_query` | Optional data-source coverage probe (see below). |
| `standard_refs` | Free-form compliance citations, shown on results. |
| `remediation_template` | Shown on `fail`. |
| `enabled` | `true`/`false` (stored as a number in KV). |

---

## THE golden rule: project the host as `dest`

The engine groups rows by host, and the host field defaults to **`dest`**
(overridable via `RST_BASELINE_HOST_FIELD`, but don't rely on that). Every
`collect.query` and `coverage_query` **must** emit a `dest` column:

```spl
… by Ports.dest | rename Ports.dest as dest
```

The CIM host field is named after the dataset the search reads:
`Ports.dest`, `Services.dest`, `Processes.dest` for the Endpoint model (its
root datasets; there is no `Endpoint` object, so `Endpoint.dest` matches
nothing) and `All_Inventory.dest` for Compute_Inventory. A rule that emits a
dotted name or any other host column will group every row under one bogus
host and produce garbage verdicts. Rules written with `Endpoint.dest` before
2.0.21 are corrected when they are read.

---

## The three operators — what your query must return

The engine runs `collect.query` once, groups rows per host, then per host:

| Operator | Your query returns | Verdict logic |
|----------|--------------------|---------------|
| `expect_empty` | **the violating rows only** (e.g. hosts where telnet *is* listening) | rows present → `fail`; no rows → `pass` |
| `expect_nonempty` | **the compliant rows only** (e.g. hosts where auditd *is* running) | rows present → `pass`; no rows → `fail` |
| `eol` | one row per host with `name` + `version` (+ `dest`) | version judged against the local `copilot_eol_catalog`; EOL → `fail`, catalog miss → `error` |

So for `expect_empty` you push the *condition being forbidden* into the `where`
clause (`Ports.dest_port=23`). For `expect_nonempty` you push the *condition
being required* (`Services.service_name=auditd Services.status=running`).

`eol` example (OS end-of-life over the Compute_Inventory model):

```spl
| tstats latest(All_Inventory.OS.os) as name latest(All_Inventory.version) as version
    from datamodel=Compute_Inventory.All_Inventory where nodename=All_Inventory.OS by All_Inventory.dest
  | rename All_Inventory.dest as dest
```

The EOL judge reads only the **local** `copilot_eol_catalog` (populated
out-of-band by `bin/eol_sync.py`). No network at evaluation time. A version not
in the catalog is an honest `error`, never a silent pass.

---

## Coverage probes — don't inflate compliance on unmonitored hosts

The trap with `expect_empty`: a host that never reported the data source and a
host that is genuinely clean **both return zero rows** → both would score `pass`.
That inflates compliance for hosts you aren't actually monitoring.

Add an optional `collect.coverage_query` — a `tstats` that answers *"which hosts
reported this data source at all?"*:

```spl
| tstats count from datamodel=Endpoint.Ports by Ports.dest | rename Ports.dest as dest
```

With a coverage query present, an `expect_empty`/`expect_nonempty` rule behaves:

- host has violating/compliant rows → `fail`/`pass` as usual;
- host has **zero rows but IS covered** → the true verdict (`pass`/`fail`);
- host has **zero rows and is NOT covered** → **`error`**, `actual = "无监控数据（未覆盖）"`.

`error` verdicts are **excluded from the compliance score denominator**
(`score = pass / (pass + fail) × 100`), so unmonitored hosts neither inflate nor
tank the number — they surface as "no data" instead. If the coverage probe
itself fails to run, every zero-row host is recorded as `error` (fail-honest,
never silent pass).

**Cost note:** coverage results are cached per query string for the run, so many
rules over the same datamodel share a single coverage search. Reuse the *exact
same* `coverage_query` string across sibling rules to get that sharing.

Rules with no `coverage_query` keep the legacy behavior (zero rows → pass/fail by
operator) — fully backward compatible.

---

## CIM acceleration pitfalls (read before debugging "everything passes")

The CIS rules run `| tstats from datamodel=Endpoint.…`, which reads the
**accelerated** datamodel summaries. Two things that will silently return zero
rows on a mis-set-up Splunk:

1. **The datamodel must be accelerated.** In a real CIM deployment
   `Splunk_SA_CIM` accelerates `Endpoint` / `Compute_Inventory`. Without
   acceleration, `tstats from datamodel=…` returns nothing and every
   `expect_empty` rule reads as `pass` (empty) — exactly why the coverage probe
   above exists, but you still want acceleration on.

2. **Acceleration constraints only match indexed fields** (`index`,
   `sourcetype`, `host`) — **not search-time extracted fields.** A datamodel
   whose object constraint filters on an extracted field (e.g. `cim_object=port`)
   accelerates to **zero rows**; the same constraint on an indexed field
   (`sourcetype=cim:port`) accelerates correctly. If you build a custom/test
   datamodel to exercise these rules, constrain on indexed fields only.

   > (Splunk trial containers have additionally been observed to accelerate the
   > root datamodel but not child event objects like `Endpoint.Ports`. If a
   > root-object `tstats` returns rows but a child-object one doesn't, suspect
   > the environment's acceleration, not the rule.)

### Verification note (real Splunk)

The shipped CIS searches were run against the official Splunk_SA_CIM 8.8.0
(unaccelerated) on 2026-11-25, over tagged endpoint and inventory events: each
collect and coverage search returned the expected hosts, and the verdict matrix
held (a host with a violation → `fail`, clean and covered → `pass`, uncovered →
`error`). Before 2.0.21 the pack grouped by `Endpoint.dest`, which the CIM does
not define, and every search returned nothing. `scripts/smoke_baseline_cim.py`
still exercises the engine over a synthetic datamodel; it does not prove the CIM
field paths. Name a child dataset with `where nodename=<lineage>` on its root
(as the `eol` example does): an unaccelerated model rejects a child named
directly in `datamodel=`.

---

## Checklist for a new rule

- [ ] `collect.query` (and `coverage_query`) end with `… by <Dataset>.dest | rename <Dataset>.dest as dest` (e.g. `Ports.dest`).
- [ ] Operator matches what the query returns (violations for `expect_empty`, compliant rows for `expect_nonempty`, `name`+`version` for `eol`).
- [ ] `judge.field` names a column the query actually projects.
- [ ] `expect_empty`/`expect_nonempty` rules have a `coverage_query` over the same datamodel.
- [ ] Unique `rule_id`; `standard_refs` + `remediation_template` filled.
- [ ] Import validates (`op=import_rules` reports per-rule errors); run once and confirm verdicts on a known host.
