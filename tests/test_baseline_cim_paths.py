# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Baseline searches use the field paths the Splunk CIM actually defines.

Checked against Splunk_SA_CIM 8.8.0 on a live box: the Endpoint model's root
datasets are Ports / Services / Processes (no `Endpoint` object), and the OS
name is `All_Inventory.OS.os` on the OS child of Compute_Inventory.
"""
import json
import os

import copilot_baseline_store as store
from copilot_baseline_core import normalize_cim_query
from copilot_baseline_data import DEFAULT_HOST_SOURCE

PACK = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "baseline_rules_cis.json")
OLD_TELNET = ("| tstats latest(Ports.dest_port) as dest_port from datamodel=Endpoint.Ports where Ports.transport=tcp "
              "Ports.dest_port=23 by Endpoint.dest | rename Endpoint.dest as dest")
OLD_EOL = ("| tstats latest(All_Inventory.os) as name latest(All_Inventory.version) as version "
           "from datamodel=Compute_Inventory.All_Inventory.OS by All_Inventory.dest | rename All_Inventory.dest as dest")


def test_bundled_pack_uses_cim_paths():
    for r in json.load(open(PACK, encoding="utf-8")):
        for k in ("query", "coverage_query"):
            q = r["collect"].get(k) or ""
            assert "Endpoint.dest" not in q, r["rule_id"]
            assert normalize_cim_query(q) == q, r["rule_id"]


def test_host_enumeration_uses_processes_dest():
    assert "by Processes.dest" in DEFAULT_HOST_SOURCE and "Endpoint.dest" not in DEFAULT_HOST_SOURCE


def test_old_endpoint_query_is_rewritten_per_dataset():
    assert normalize_cim_query(OLD_TELNET) == OLD_TELNET.replace("Endpoint.dest", "Ports.dest")
    svc = "| tstats count from datamodel=Endpoint.Services by Endpoint.dest | rename Endpoint.dest as dest"
    assert normalize_cim_query(svc) == svc.replace("Endpoint.dest", "Services.dest")


def test_old_eol_query_is_rewritten():
    new = normalize_cim_query(OLD_EOL)
    assert "datamodel=Compute_Inventory.All_Inventory where nodename=All_Inventory.OS by" in new
    assert "latest(All_Inventory.OS.os) as name" in new


def test_other_searches_are_left_alone():
    for q in ("", "search index=main | stats count by host",
              "| datamodel Endpoint Ports search | stats count by Endpoint.dest"):
        assert normalize_cim_query(q) == q


def test_stored_rules_from_the_old_pack_run_the_fixed_search():
    doc = {"rule_id": "CIS-L-2.2.1-telnet", "title": "t", "category": "c", "platform": "linux", "severity": "high",
           "judge": json.dumps({"operator": "expect_empty", "field": "dest_port"}),
           "collect_query": OLD_TELNET, "coverage_query": OLD_TELNET, "enabled": 1}
    rule = store.rule_from_kv(doc)
    assert "Endpoint.dest" not in rule.collect_query and "Endpoint.dest" not in rule.coverage_query

    class KV:
        def query_all(self, coll, query=None):
            return [dict(doc)]

    listed = store.list_all_rules(KV())[0]
    assert "by Ports.dest" in listed["collect_query"]
