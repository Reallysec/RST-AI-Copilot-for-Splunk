# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""copilot_kb_sync: Splunk objects → KB docs, idempotent diff, scheduled tick."""

import json

import copilot_kb_sync as ks


def _acl(app, sharing="global", read=("*",)):
    return {"app": app, "sharing": sharing, "perms": {"read": list(read)}}


def _fetch(entries_by_path):
    return lambda p, a=None: {"entry": entries_by_path.get(p, [])}


def test_collect_each_kind_has_usage_hint():
    fake = {
        "/servicesNS/-/-/saved/searches": [
            {"name": "brute", "acl": _acl("search"), "content": {"search": "index=a | stats count"}},
            {"name": "empty", "acl": _acl("search"), "content": {}},  # no SPL → skipped
        ],
        "/servicesNS/-/-/data/transforms/lookups": [
            {"name": "asset_owner", "acl": _acl("search"),
             "content": {"filename": "asset_owner.csv", "fields_list": "host,owner"}}],
        "/servicesNS/-/-/admin/macros": [
            {"name": "failed_logins(1)", "acl": _acl("search"), "content": {"definition": "index=a"}}],
        "/servicesNS/-/-/datamodel/model": [
            {"name": "Web", "acl": _acl("cim"),
             "content": {"description": json.dumps({"objects": [{"objectName": "Web", "fields": [{"fieldName": "uri"}]}]})}}],
        "/servicesNS/-/-/data/ui/views": [
            {"name": "d", "acl": _acl("search"), "content": {"label": "D", "eai:data": "<q><query>index=a</query></q>"}},
            {"name": "nopanel", "acl": _acl("search"), "content": {"eai:data": "<dashboard/>"}}],
        "/servicesNS/-/-/saved/eventtypes": [
            {"name": "et", "acl": _acl("search"), "content": {"search": "sourcetype=x"}}],
    }
    docs = ks.collect(_fetch(fake), sample=lambda n: [{"host": "h1", "owner": "o1"}])
    by_kind = {d["kind"]: d for d in docs}
    assert set(by_kind) == {"savedsearch", "lookup", "macro", "datamodel", "dashboard", "eventtype"}
    assert by_kind["lookup"]["ref"] == "search/asset_owner"
    assert "| lookup asset_owner" in by_kind["lookup"]["text"] and "h1" in by_kind["lookup"]["text"]
    assert "`failed_logins(1)`" in by_kind["macro"]["text"]
    assert "datamodel=Web" in by_kind["datamodel"]["text"] and "uri" in by_kind["datamodel"]["text"]
    assert "eventtype=et" in by_kind["eventtype"]["text"]
    assert all(d["title"].startswith(d["kind"] + ": ") for d in docs)


def test_collect_survives_one_kind_failing():
    def fetch(p, a=None):
        if "macros" in p:
            raise RuntimeError("403")
        return {"entry": [{"name": "s", "acl": _acl("search"), "content": {"search": "x"}}]} if "saved/searches" in p else {}
    docs = ks.collect(fetch, kinds=("savedsearches", "macros"))
    assert [d["kind"] for d in docs] == ["savedsearch"]


def test_lookup_sample_failure_is_not_fatal():
    fake = {"/servicesNS/-/-/data/transforms/lookups": [
        {"name": "big", "acl": _acl("search"), "content": {"filename": "big.csv"}}]}

    def boom(n):
        raise RuntimeError("too big")
    docs = ks.collect(_fetch(fake), kinds=("lookups",), sample=boom)
    assert len(docs) == 1 and "Sample rows" not in docs[0]["text"]


def test_sync_is_idempotent_and_prunes():
    docs = [{"kind": "macro", "ref": "search/m", "title": "macro: m", "text": "v1"},
            {"kind": "lookup", "ref": "search/l", "title": "lookup: l", "text": "x"}]
    store, calls = {}, []

    def add(t, x, u, m):
        store[m["ref"]] = {"doc_id": "id-" + m["ref"], "hash": m["hash"]}
        calls.append(("add", m["ref"], m["source"]))

    def delete(did):
        calls.append(("del", did))
        store.pop(did.replace("id-", ""), None)

    assert ks.sync(docs, {}, add, delete) == {"added": 2, "updated": 0, "unchanged": 0, "removed": 0}
    assert all(c[2] == ks.SOURCE for c in calls if c[0] == "add")
    assert ks.sync(docs, dict(store), add, delete) == {"added": 0, "updated": 0, "unchanged": 2, "removed": 0}
    docs[0]["text"] = "v2"
    c = ks.sync(docs[:1], dict(store), add, delete)
    assert (c["updated"], c["removed"], c["unchanged"]) == (1, 1, 0)
    assert ("del", "id-search/l") in calls


def test_existing_objects_filters_by_source():
    rows = [{"doc_id": "a", "meta": {"source": ks.SOURCE, "ref": "search/x", "hash": "h"}},
            {"doc_id": "b", "meta": {"source": "manual"}},
            {"doc_id": "c", "meta": {}}]
    assert ks.existing_objects(lambda: rows) == {"search/x": {"doc_id": "a", "hash": "h"}}


class _KV:
    def __init__(self):
        self.d = {}

    def get(self, coll, key):
        return self.d.get(key)

    def upsert(self, coll, key, doc):
        self.d[key] = doc


def test_tick_respects_enabled_and_interval():
    kv, ran = _KV(), []
    runner = lambda sk, kinds: ran.append(kinds) or {"added": 0}  # noqa: E731
    assert ks.tick_kb_sync(kv, "sk", conf={"enabled": "0"}, now=10, runner=runner) is None
    assert ks.tick_kb_sync(kv, "sk", conf={"enabled": "1", "interval_hours": "2", "kinds": "macros, lookups"},
                           now=10, runner=runner) == {"added": 0}
    assert ran == [("macros", "lookups")]
    assert ks.tick_kb_sync(kv, "sk", conf={"enabled": "1", "interval_hours": "2"}, now=10 + 3600, runner=runner) is None
    assert ks.tick_kb_sync(kv, "sk", conf={"enabled": "1", "interval_hours": "2"}, now=10 + 7201, runner=runner)
    assert len(ran) == 2 and kv.d[ks.STATE_KEY]["ts"] == 7211


def test_demo_runs():
    ks.demo()


def test_reference_block_puts_objects_first_with_use_hint():
    import copilot_kb as kb
    hits = [{"title": "runbook", "text": "y", "meta": {}},
            {"title": "lookup: asset_owner", "text": "| lookup asset_owner", "meta": {"source": ks.SOURCE}}]
    b = kb.reference_block(hits, "airgapped")
    assert "本实例已有的 Splunk 对象" in b and b.index("asset_owner") < b.index("runbook")
    assert "本实例" not in kb.reference_block([hits[0]], "airgapped")


def test_splunk_plumbing_apps_are_skipped():
    fake = {"/servicesNS/-/-/saved/eventtypes": [
        {"name": "splunkd-log", "acl": _acl("splunk_monitoring_console"), "content": {"search": "x"}},
        {"name": "mine", "acl": _acl("search"), "content": {"search": "y"}},
        {"name": "cim", "acl": _acl("Splunk_SA_CIM"), "content": {"search": "z"}}]}
    docs = ks.collect(_fetch(fake), kinds=("eventtypes",))
    assert [d["ref"] for d in docs] == ["search/mine", "Splunk_SA_CIM/cim"]


def test_private_and_restricted_objects_never_reach_the_kb():
    """Audit 2026-12: the sync reads /-/- with an admin session, every viewer reads the KB."""
    fake = {"/servicesNS/-/-/saved/searches": [
        {"name": n, "acl": acl, "content": {"search": "index=hr"}} for n, acl in (
            ("shared", _acl("search", "app")),
            ("private", _acl("search", "user")),
            ("admins_only", _acl("search", "global", ("admin",))),
            ("no_acl", {"app": "search"}))]}
    assert [d["ref"] for d in ks.collect(_fetch(fake), kinds=("savedsearches",))] == ["search/shared"]


def test_lookup_name_cannot_carry_spl(monkeypatch):
    import copilot_kb
    import copilot_schema
    ran = []
    entries = [{"name": n, "acl": _acl("search"), "content": {"filename": "x.csv"}}
               for n in ("geo | append [| rest /services/storage/passwords]", 'x" | delete', "asset_owner")]
    monkeypatch.setattr(ks, "_splunk_fetch", lambda sk: _fetch({"/servicesNS/-/-/data/transforms/lookups": entries}))
    monkeypatch.setattr(copilot_schema, "oneshot", lambda sk, spl, count=0: ran.append(spl) or [])
    monkeypatch.setattr(copilot_kb, "list_docs", lambda sk: [])
    monkeypatch.setattr(copilot_kb, "add_doc", lambda *a, **k: None)
    ks.run("sk", ("lookups",))
    assert ran == ['| inputlookup "asset_owner" | head 3']
