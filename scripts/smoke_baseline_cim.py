# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""P1-6 B2 smoke: prove the baseline engine produces correct verdicts from a REAL
Splunk CIM datamodel search, end-to-end, on rst-splunk-8000.

Trial-container child-object DM acceleration is broken (a container quirk, not a
code defect), so the shipped CIS rules' `| tstats from datamodel=` returns empty
here. Raw `| datamodel <dm> search` DOES return rows (proven), and is functionally
equivalent — prod's accelerated tstats is SA_CIM-guaranteed. So this smoke runs
the SAME operators + dest projection + P1-4 coverage gate, just over the raw form,
against the synthetic CIM events in the copilot_cim_smoke app.

Run inside the container:  splunk cmd python3 smoke_baseline_cim.py <SESSION_KEY>

Smoke data (synthetic): Ports host-a{22,23} host-b{22}; Services host-a=auditd
running, host-b=sshd. Expected over hosts [host-a, host-b, host-ghost]:
  SMK-telnet (expect_empty, 23):   a=fail  b=pass  ghost=error(uncovered)
  SMK-auditd (expect_nonempty):    a=pass  b=fail  ghost=error(uncovered)
The shipped CIS rules stay enabled and also run (tstats -> empty here); their
results are ignored — we assert only on the SMK-* verdict matrix.
"""
import sys

APP = "/opt/splunk/etc/apps/rst_splunk_ai_copilot/bin"
sys.path.insert(0, APP)
sys.path.insert(0, APP + "/lib")

from copilot_kvstore import KVStore
import copilot_baseline_store as store
import copilot_baseline_engine as engine
from copilot_baseline_core import Rule

RULES_COLL = "copilot_baseline_rules"
SMOKE_IDS = ["SMK-telnet", "SMK-auditd"]
HOSTS = ["host-a", "host-b", "host-ghost"]

TELNET = Rule.from_dict({
    "rule_id": "SMK-telnet", "title": "telnet not listening (raw DM)", "category": "net",
    "platform": "linux", "severity": "high",
    "judge": {"operator": "expect_empty", "field": "dest_port"},
    "collect": {
        "query": ("| datamodel Endpoint Ports search "
                  "| search Endpoint.Ports.dest_port=23 "
                  "| stats latest(Endpoint.Ports.dest_port) as dest_port by Endpoint.dest "
                  "| rename Endpoint.dest as dest"),
        "coverage_query": ("| datamodel Endpoint Ports search "
                           "| stats count by Endpoint.dest | rename Endpoint.dest as dest"),
    },
})
AUDITD = Rule.from_dict({
    "rule_id": "SMK-auditd", "title": "auditd running (raw DM)", "category": "log",
    "platform": "linux", "severity": "high",
    "judge": {"operator": "expect_nonempty", "field": "status"},
    "collect": {
        "query": ("| datamodel Endpoint Services search "
                  "| search Endpoint.Services.service_name=auditd Endpoint.Services.status=running "
                  "| stats latest(Endpoint.Services.status) as status by Endpoint.dest "
                  "| rename Endpoint.dest as dest"),
        "coverage_query": ("| datamodel Endpoint Services search "
                           "| stats count by Endpoint.dest | rename Endpoint.dest as dest"),
    },
})

EXPECTED = {
    ("SMK-telnet", "host-a"): "fail",
    ("SMK-telnet", "host-b"): "pass",
    ("SMK-telnet", "host-ghost"): "error",
    ("SMK-auditd", "host-a"): "pass",
    ("SMK-auditd", "host-b"): "fail",
    ("SMK-auditd", "host-ghost"): "error",
}


def main():
    sk = sys.argv[1]
    kv = KVStore(sk)
    for r in (TELNET, AUDITD):
        store.upsert_rule(kv, r)
    try:
        engine.run_baseline(sk, "smk-b2", hosts=HOSTS,
                            now_iso="2026-07-12T00:00:00+00:00", kv=kv)
        rows = store.list_results(kv, run_id="smk-b2")
        got = {(x["rule_id"], x["host"]): x["verdict"]
               for x in rows if x["rule_id"] in SMOKE_IDS}
        ok = True
        for k, want in EXPECTED.items():
            have = got.get(k)
            if have != want:
                ok = False
            print(f"  {'OK ' if have == want else 'XX '}{k[0]:11} {k[1]:11} want={want:6} got={have}")
        print("SMOKE", "PASS" if ok else "FAIL")
        if not ok:
            sys.exit(1)
    finally:
        for rid in SMOKE_IDS:
            try:
                kv.delete(RULES_COLL, rid)
            except Exception:
                pass
        try:
            kv.delete_query("copilot_baseline_results", {"run_id": "smk-b2"})
            kv.delete_query("copilot_baseline_runs", {"run_id": "smk-b2"})
        except Exception:
            pass


if __name__ == "__main__":
    main()
