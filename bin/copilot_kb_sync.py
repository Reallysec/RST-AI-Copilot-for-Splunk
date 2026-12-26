# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Turn the customer's own Splunk objects into knowledge-base entries.

NL→SPL is only as good as what the model knows about THIS instance: which
lookups exist, what a macro expands to, which data models are accelerated.
Nobody uploads that by hand. This module reads the objects every
user may read (``_public``) and stores one KB doc per object, so `search_kb` / the reference block
surface "use `| lookup asset_owner host OUTPUT owner`" instead of guessing.

Idempotent by ``ref`` (app/name): a doc whose content hash is unchanged is
left alone; changed ones are replaced; objects that disappeared are removed.

Every REST read goes through ``fetch(path, getargs)`` so ``demo()`` and tests
run with a fake; production passes ``_splunk_fetch``.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import time

from copilot_schema import is_safe_name

logger = logging.getLogger(__name__)

SOURCE = "splunk_object"
KINDS = ("savedsearches", "lookups", "macros", "datamodels", "dashboards", "eventtypes")
# ponytail: one number, not per-kind budgets — raise if a customer has >2000 objects.
MAX_PER_KIND = 500
LOOKUP_MAX_BYTES = 50 * 1024 * 1024

_NS = "/servicesNS/-/-"
# Splunk's own plumbing apps ship hundreds of dashboards / eventtypes nobody
# writes SPL against (monitoring console, instrumentation, secure gateway…).
# First real sync on a stock 10.x box pulled 450 objects, ~400 of them noise.
# Keep Splunk_SA_CIM / Splunk_TA_* (customers do query those); skip ourselves.
_SKIP_APPS = {"learned", "SplunkForwarder", "SplunkLightForwarder", "introspection_generator_addon",
              "python_upgrade_readiness_app", "rst_splunk_ai_copilot", "splunk_secure_gateway",
              "splunk_monitoring_console", "splunk_instrumentation", "splunk_httpinput", "splunk_archiver",
              "splunk_metrics_workspace", "splunk_rapid_diag", "splunk_internal_metrics", "splunk_ingest_actions",
              "splunk_assist", "splunk_gdi", "splunk_essentials_9_0", "splunk-dashboard-studio", "appsbrowser",
              "alert_logevent", "alert_webhook", "legacy", "sample_app", "user-prefs", "gettingstarted"}


def _skip(e):
    app = _app(e)
    return app in _SKIP_APPS or app.startswith(("splunk_essentials", "splunk_secure"))


_QUERY_RE = re.compile(r"<query>(.*?)</query>", re.S)


def _public(e):
    """Shared beyond its owner and readable by everyone. The sync runs with an
    admin's (or the system) session, but every copilot user can read the KB."""
    acl = e.get("acl") or {}
    return acl.get("sharing") in ("app", "global", "system") and "*" in ((acl.get("perms") or {}).get("read") or [])


def _splunk_fetch(session_key):
    import splunk.rest as rest

    def fetch(path, getargs=None):
        args = {"output_mode": "json", "count": str(MAX_PER_KIND)}
        args.update(getargs or {})
        _resp, content = rest.simpleRequest(path, sessionKey=session_key, method="GET",
                                            getargs=args, raiseAllErrors=True)
        return json.loads(content) if content else {}
    return fetch


def _entries(fetch, path, **getargs):
    try:
        return [e for e in (fetch(path, getargs).get("entry") or []) if isinstance(e, dict) and _public(e) and not _skip(e)]
    except Exception as e:  # noqa: BLE001 — one kind failing must not kill the sync
        logger.warning("kb_sync: %s unavailable: %s", path, str(e)[:160])
        return []


def _app(e):
    return ((e.get("acl") or {}).get("app")) or "search"


def _doc(kind, e, body):
    name = e.get("name", "")
    return {"kind": kind, "ref": f"{_app(e)}/{name}", "title": f"{kind}: {name}",
            "text": body.strip()}


# ---- collectors -------------------------------------------------------------

def _savedsearches(fetch):
    out = []
    for e in _entries(fetch, f"{_NS}/saved/searches", search="disabled=0"):
        c = e.get("content") or {}
        if not c.get("search"):
            continue
        body = (f"Saved search `{e.get('name')}` (app {_app(e)})\n"
                f"Description: {c.get('description') or '-'}\n"
                f"Schedule: {c.get('cron_schedule') or 'ad hoc'}\n"
                f"SPL:\n{c.get('search')}")
        out.append(_doc("savedsearch", e, body))
    return out


def _lookups(fetch, sample):
    out = []
    for e in _entries(fetch, f"{_NS}/data/transforms/lookups"):
        c = e.get("content") or {}
        name = e.get("name", "")
        fields = c.get("fields_list") or ""
        lines = [f"Lookup `{name}` (app {_app(e)}), file {c.get('filename') or c.get('collection') or '-'}",
                 f"Fields: {fields or '-'}",
                 f"Use: `| lookup {name} <field> OUTPUT <field>`"]
        # The name goes into SPL run with the syncing session: plain names only.
        if sample is not None and c.get("filename") and is_safe_name(name):
            try:
                rows = sample(name)
                if rows:
                    lines.append("Columns: " + ", ".join(rows[0].keys()))
                    lines.append("Sample rows: " + json.dumps(rows[:3], ensure_ascii=False)[:1500])
            except Exception as ex:  # noqa: BLE001
                logger.info("kb_sync: lookup sample %s skipped: %s", name, str(ex)[:120])
        out.append(_doc("lookup", e, "\n".join(lines)))
    return out


def _macros(fetch):
    out = []
    for e in _entries(fetch, f"{_NS}/admin/macros"):
        c = e.get("content") or {}
        name = e.get("name", "")
        body = (f"Macro `{name}` (app {_app(e)})\nArgs: {c.get('args') or '-'}\n"
                f"Definition: {c.get('definition') or '-'}\nUse: `{name}`")
        out.append(_doc("macro", e, body))
    return out


def _datamodels(fetch):
    out = []
    for e in _entries(fetch, f"{_NS}/datamodel/model"):
        c = e.get("content") or {}
        try:
            desc = json.loads(c.get("description") or "{}")
        except ValueError:
            desc = {}
        objs = []
        for o in desc.get("objects") or []:
            fields = [f.get("fieldName") for f in (o.get("fields") or []) if f.get("fieldName")]
            objs.append(f"- {o.get('objectName')}: {', '.join(fields[:40])}")
        acc = "accelerated" if str(c.get("acceleration", "")).find('"enabled": true') >= 0 else "not accelerated"
        body = (f"Data model `{e.get('name')}` (app {_app(e)}), {acc}\n"
                f"Use: `| tstats count from datamodel={e.get('name')} by <Object>.<field>`\n" + "\n".join(objs))
        out.append(_doc("datamodel", e, body))
    return out


def _dashboards(fetch):
    out = []
    for e in _entries(fetch, f"{_NS}/data/ui/views"):
        c = e.get("content") or {}
        xml = c.get("eai:data") or ""
        queries = [q.strip() for q in _QUERY_RE.findall(xml) if q.strip()]
        if not queries:
            continue
        body = (f"Dashboard `{c.get('label') or e.get('name')}` (app {_app(e)})\nPanel searches:\n"
                + "\n".join(f"- {q}" for q in queries[:20]))
        out.append(_doc("dashboard", e, body))
    return out


def _eventtypes(fetch):
    out = []
    for e in _entries(fetch, f"{_NS}/saved/eventtypes"):
        c = e.get("content") or {}
        body = (f"Eventtype `{e.get('name')}` (app {_app(e)})\nSearch: {c.get('search') or '-'}\n"
                f"Tags: {c.get('tags') or '-'}\nUse: `eventtype={e.get('name')}`")
        out.append(_doc("eventtype", e, body))
    return out


def collect(fetch, kinds=KINDS, sample=None):
    """Read the requested object kinds → list of {kind, ref, title, text}."""
    docs = []
    for k in kinds:
        if k == "savedsearches":
            docs += _savedsearches(fetch)
        elif k == "lookups":
            docs += _lookups(fetch, sample)
        elif k == "macros":
            docs += _macros(fetch)
        elif k == "datamodels":
            docs += _datamodels(fetch)
        elif k == "dashboards":
            docs += _dashboards(fetch)
        elif k == "eventtypes":
            docs += _eventtypes(fetch)
    return docs


# ---- sync -------------------------------------------------------------------

def _hash(text):
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:16]


def sync(docs, existing, add, delete, user="system"):
    """Diff ``docs`` (from collect) against ``existing`` KB docs with
    meta.source == SOURCE ({ref: {doc_id, hash}}) and apply via add/delete.
    Returns counts. Pure: callers inject the store functions."""
    seen = set()
    added = updated = unchanged = 0
    for d in docs:
        seen.add(d["ref"])
        h = _hash(d["text"])
        old = existing.get(d["ref"])
        if old and old.get("hash") == h:
            unchanged += 1
            continue
        if old:
            delete(old["doc_id"])
            updated += 1
        else:
            added += 1
        add(d["title"], d["text"], user,
            {"source": SOURCE, "kind": d["kind"], "ref": d["ref"], "hash": h})
    removed = 0
    for ref, old in existing.items():
        if ref not in seen:
            delete(old["doc_id"])
            removed += 1
    return {"added": added, "updated": updated, "unchanged": unchanged, "removed": removed}


def existing_objects(list_docs):
    """{ref: {doc_id, hash}} for KB docs that came from a previous sync."""
    out = {}
    for d in list_docs():
        m = d.get("meta") or {}
        if m.get("source") == SOURCE and m.get("ref"):
            out[m["ref"]] = {"doc_id": d["doc_id"], "hash": m.get("hash")}
    return out


def run(session_key, kinds=KINDS, user="system"):
    """Production entry: collect from splunkd, diff against KV, write."""
    import copilot_kb
    from copilot_schema import oneshot
    fetch = _splunk_fetch(session_key)

    def sample(name):
        return oneshot(session_key, f'| inputlookup "{name}" | head 3', count=3)

    started = time.time()
    docs = collect(fetch, kinds, sample=sample)
    counts = sync(docs, existing_objects(lambda: copilot_kb.list_docs(session_key)),
                  add=lambda t, x, u, m: copilot_kb.add_doc(session_key, t, x, u, metadata=m),
                  delete=lambda did: copilot_kb.delete_doc(session_key, did), user=user)
    counts["elapsed_ms"] = int((time.time() - started) * 1000)
    counts["kinds"] = list(kinds)
    return counts


# ---- scheduled ------------------------------------------------------------------

STATE_KEY = "kb_sync"


def _conf(conf=None):
    if conf is not None:
        return conf
    try:
        from splunk.clilib import cli_common
        return cli_common.getConfStanza("copilot", "kb_sync") or {}
    except Exception:  # noqa: BLE001
        return {}


def tick_kb_sync(kv, session_key, *, conf=None, now=None, runner=run):
    """copilot_tick job: when [kb_sync] enabled and interval elapsed, sync."""
    st = _conf(conf)
    if str(st.get("enabled", "0")).lower() not in ("1", "true", "yes"):
        return None
    hours = float(st.get("interval_hours") or 24)
    kinds = tuple(k.strip() for k in str(st.get("kinds") or ",".join(KINDS)).split(",") if k.strip())
    now = time.time() if now is None else now
    last = kv.get("copilot_state", STATE_KEY) or {}
    if last.get("ts") and now - float(last["ts"]) < hours * 3600:
        return None
    counts = runner(session_key, kinds)
    kv.upsert("copilot_state", STATE_KEY, {"ts": now, "counts": counts, "kinds": list(kinds)})
    return counts


def demo():
    """Offline self-check with a fake splunkd."""
    def pub(app):
        return {"app": app, "sharing": "global", "perms": {"read": ["*"]}}

    fake = {
        "/servicesNS/-/-/saved/searches": {"entry": [
            {"name": "ssh brute", "acl": pub("search"),
             "content": {"search": "index=sec | stats count by src", "cron_schedule": "*/5 * * * *"}}]},
        "/servicesNS/-/-/data/transforms/lookups": {"entry": [
            {"name": "asset_owner", "acl": pub("search"),
             "content": {"filename": "asset_owner.csv", "fields_list": "host,owner"}}]},
        "/servicesNS/-/-/admin/macros": {"entry": [
            {"name": "failed_logins(1)", "acl": pub("search"),
             "content": {"args": "window", "definition": "index=sec \"Failed password\" earliest=-$window$"}}]},
        "/servicesNS/-/-/datamodel/model": {"entry": [
            {"name": "Authentication", "acl": pub("Splunk_SA_CIM"),
             "content": {"description": json.dumps({"objects": [
                 {"objectName": "Authentication", "fields": [{"fieldName": "src"}, {"fieldName": "user"}]}]})}}]},
        "/servicesNS/-/-/data/ui/views": {"entry": [
            {"name": "soc", "acl": pub("search"),
             "content": {"label": "SOC", "eai:data": "<dashboard><query>index=sec | timechart count</query></dashboard>"}}]},
        "/servicesNS/-/-/saved/eventtypes": {"entry": []},
    }
    docs = collect(lambda p, a=None: fake.get(p, {}), sample=lambda n: [{"host": "web01", "owner": "ops"}])
    assert [d["kind"] for d in docs] == ["savedsearch", "lookup", "macro", "datamodel", "dashboard"], docs
    assert "| lookup asset_owner" in docs[1]["text"] and "web01" in docs[1]["text"]
    assert "tstats" in docs[3]["text"] and "Authentication.src" not in docs[3]["text"]

    store = {}
    adds, dels = [], []

    def add(t, x, u, m):
        store[m["ref"]] = {"doc_id": m["ref"], "hash": m["hash"]}
        adds.append(m["ref"])

    def delete(did):
        dels.append(did)
        store.pop(did, None)

    c1 = sync(docs, {}, add, delete)
    assert (c1["added"], c1["updated"], c1["removed"]) == (5, 0, 0), c1
    c2 = sync(docs, dict(store), add, delete)
    assert c2 == {"added": 0, "updated": 0, "unchanged": 5, "removed": 0}, c2
    docs[0]["text"] += " changed"
    c3 = sync(docs[:4], dict(store), add, delete)
    assert (c3["updated"], c3["removed"], c3["unchanged"]) == (1, 1, 3), c3

    class KV:
        def __init__(self):
            self.d = {}

        def get(self, coll, key):
            return self.d.get(key)

        def upsert(self, coll, key, doc):
            self.d[key] = doc
    kv = KV()
    ran = []
    r = tick_kb_sync(kv, "sk", conf={"enabled": "1", "interval_hours": "1"}, now=1000,
                     runner=lambda sk, kinds: ran.append(kinds) or {"added": 1})
    assert r == {"added": 1} and len(ran) == 1
    assert tick_kb_sync(kv, "sk", conf={"enabled": "1", "interval_hours": "1"}, now=2000,
                        runner=lambda *a: ran.append(1)) is None and len(ran) == 1
    assert tick_kb_sync(kv, "sk", conf={"enabled": "0"}, now=99999, runner=lambda *a: ran.append(1)) is None
    print("copilot_kb_sync self-check OK")


if __name__ == "__main__":
    demo()
