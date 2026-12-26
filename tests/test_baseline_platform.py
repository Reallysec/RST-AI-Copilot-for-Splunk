# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Baseline rules for one platform are not judged on hosts running the other."""
import copilot_baseline_engine as engine
import copilot_baseline_store as store
from copilot_baseline_core import Judge, Rule
from copilot_baseline_data import DEFAULT_PLATFORM_SOURCE, os_platform


class _KV:
    def __init__(self):
        self.d = {}

    def batch_save(self, coll, docs):
        for doc in docs:
            self.d.setdefault(coll, {})[doc["_key"]] = dict(doc)

    def query_all(self, coll, query=None):
        rows = list(self.d.get(coll, {}).values())
        for k, v in (query or {}).items():
            rows = [r for r in rows if r.get(k) == v]
        return rows

    def query(self, coll, query=None, limit=None, sort=None, skip=0, **kw):
        return self.query_all(coll, query)

    def delete(self, coll, key):
        self.d.get(coll, {}).pop(key, None)


def _rule(rule_id, platform, query):
    return Rule(rule_id=rule_id, title=rule_id, category="svc", platform=platform, severity="high",
                judge=Judge(operator="expect_nonempty", field="status"), collect_query=query)


def _search(inventory):
    def search(spl, count=0):
        if spl == DEFAULT_PLATFORM_SOURCE:
            return inventory
        if spl == "WIN_FW":
            return [{"dest": "dc-01", "status": "running"}]
        if spl == "AUDITD":
            return [{"dest": "web-01", "status": "running"}]
        return []
    return search


def _run(inventory):
    kv = _KV()
    store.upsert_rule(kv, _rule("W-fw", "windows", "WIN_FW"))
    store.upsert_rule(kv, _rule("L-auditd", "linux", "AUDITD"))
    engine.run_baseline("SK", "r1", hosts=["dc-01", "web-01", "mystery"], now_iso="2026-11-25T00:00:00+00:00",
                        kv=kv, search=_search(inventory))
    return {(r["rule_id"], r["host"]): r["verdict"] for r in kv.query_all(store.RESULTS_COLL)}


def test_os_platform():
    assert os_platform("Microsoft Windows Server 2022") == "windows"
    assert os_platform("Ubuntu") == "linux" and os_platform("Red Hat Enterprise Linux") == "linux"
    assert os_platform("") == "" and os_platform("macOS") == ""


def test_rules_skip_hosts_of_the_other_platform():
    got = _run([{"dest": "dc-01", "os": "Microsoft Windows Server 2019"}, {"dest": "web-01", "os": "Ubuntu"}])
    assert got[("W-fw", "dc-01")] == "pass" and ("W-fw", "web-01") not in got
    assert got[("L-auditd", "web-01")] == "pass" and ("L-auditd", "dc-01") not in got
    # a host the inventory doesn't know gets every rule, as before
    assert got[("W-fw", "mystery")] == "fail" and got[("L-auditd", "mystery")] == "fail"


def test_without_inventory_every_rule_runs_on_every_host():
    got = _run([])
    assert len(got) == 6
    assert got[("W-fw", "web-01")] == "fail"
