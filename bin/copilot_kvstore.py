# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Thin shared KV store helper for the copilot operations layer.

Every ported ops module (reports, notify/outbox, analysis records, enrichment,
baseline) persists to a Splunk KV store collection. Rather than re-implement the
same ``splunk.rest.simpleRequest`` boilerplate in each, they route through this
one wrapper. Same idiom as copilot_conversations.py, just generalized over the
collection name and with _key / batch helpers the ops modules need.

Owner namespace is fixed to ``nobody`` (app-shared collection); per-user
isolation is done by a caller-side ``owner``/``user`` *field* + query scope
(see copilot_conversations / analysis_store), not by KV owner namespace.

All methods raise on transport error so callers decide the failure policy
(persistence is best-effort in most producers -> they try/except; readers
usually want the error). Nothing here swallows silently.
"""

import json
import logging

import splunk.rest as rest

from copilot_coded import CodedError
from copilot_syskey import system_key

APP_NAME = "rst_splunk_ai_copilot"

logger = logging.getLogger("rst.kvstore")


def kv_sort(sort):
    """The KV store REST API's sort syntax is `field:-1` / `field:1`
    (comma-separated). Callers here write `-field` (Mongo/the Elastic edition style), which
    splunkd silently ignores and answers in storage order — measured on 10.x
    2026-10-12: `sort=-created_at` came back unsorted, `created_at:-1` newest
    first. So every "newest first" list (analysis records, reports, runs …)
    and every limit=1 "latest" lookup was arbitrary. Translate once here.
    A bare `field` measured ascending, but is spelled out as `field:1` too so
    no caller depends on an undocumented default."""
    if not sort:
        return sort
    out = []
    for part in str(sort).split(","):
        part = part.strip()
        if part.startswith("-"):
            part = f"{part[1:]}:-1"
        elif part.startswith("+"):
            part = f"{part[1:]}:1"
        elif part and ":" not in part:
            part = f"{part}:1"
        out.append(part)
    return ",".join(p for p in out if p)


class KVUnavailable(CodedError):
    """KV store not answering (anything but a 404 on a read). Retryable."""

    def __init__(self):
        super().__init__("kv_unavailable")


class KVStore:
    def __init__(self, session_key, app=APP_NAME, owner="nobody"):
        self.session_key = session_key
        self.app = app
        self.owner = owner

    def _url(self, collection, suffix=""):
        return (
            f"/servicesNS/{self.owner}/{self.app}"
            f"/storage/collections/data/{collection}{suffix}"
        )

    # ---- reads -------------------------------------------------------------
    def query(self, collection, query=None, sort=None, limit=200, skip=0, fields=None):
        """Return a list of docs. ``query`` is a KV query dict (None = all)."""
        getargs = {"limit": str(limit), "skip": str(skip)}
        if query is not None:
            getargs["query"] = json.dumps(query)
        if sort:
            getargs["sort"] = kv_sort(sort)
        if fields:
            getargs["fields"] = ",".join(fields)
        _resp, content = rest.simpleRequest(
            self._url(collection), sessionKey=system_key(self.session_key), method="GET",
            getargs=getargs, raiseAllErrors=True,
        )
        return json.loads(content) if content else []

    def query_all(self, collection, query=None, sort=None, page=2000, max_scan=50000):
        """Paginate the full result set (KV caps a single response). Mirrors
        copilot_kb._query_all so large collections (deliveries, results) don't
        silently truncate at the default limit."""
        out = []
        skip = 0
        while skip < max_scan:
            rows = self.query(collection, query=query, sort=sort, limit=page, skip=skip)
            if not rows:
                break
            out.extend(rows)
            if len(rows) < page:
                break
            skip += page
        else:
            # Loop exited on skip >= max_scan (not row exhaustion): more docs
            # exist than we scanned. Callers see a truncated set — say so, don't
            # let a large collection silently drop its tail.
            logger.warning("query_all hit max_scan=%d on %s; results truncated", max_scan, collection)
        return out

    def get(self, collection, key):
        """Fetch one doc by _key, or None if absent (404 only). Any other error
        (503 / connection refused while the KV store warms up after a splunkd
        restart) raises KVUnavailable: "absent" would let a caller say
        "not accepted" and a read-modify-write overwrite saved config."""
        try:
            _resp, content = rest.simpleRequest(
                self._url(collection, "/" + _enc_key(key)),
                sessionKey=system_key(self.session_key), method="GET", raiseAllErrors=True,
            )
        except Exception as e:  # noqa: BLE001 — re-raised as KVUnavailable below
            if getattr(e, "statusCode", None) == 404:
                return None
            raise KVUnavailable() from e
        return json.loads(content) if content else None

    # ---- writes ------------------------------------------------------------
    def insert(self, collection, doc):
        """Insert a doc. If ``doc`` has ``_key`` and it exists, KV returns 409;
        use ``upsert`` when you want create-or-replace."""
        _resp, content = rest.simpleRequest(
            self._url(collection), sessionKey=system_key(self.session_key), method="POST",
            jsonargs=json.dumps(doc), raiseAllErrors=True,
        )
        return json.loads(content) if content else None

    def upsert(self, collection, key, doc):
        """Create-or-replace a doc at ``key``. Uses batch_save (KV upsert-by-_key)
        so it works whether or not the key already exists — POSTing to the
        /<collection>/<key> update endpoint 404s when the doc is absent, which is
        NOT what a create-or-replace should do."""
        body = dict(doc)
        body["_key"] = key
        return self.batch_save(collection, [body])

    def insert_if_absent(self, collection, key, doc):
        """Idempotent claim: insert doc at ``key`` only if it doesn't exist.
        Returns True if this call created it, False if it was already there.
        Used for calendar-boundary report firing + outbox dedup under SHC where
        multiple tick runs race (KV enforces _key uniqueness on insert)."""
        body = dict(doc)
        body["_key"] = key
        try:
            self.insert(collection, body)
            return True
        except rest.splunk.RESTException as e:
            if getattr(e, "statusCode", None) == 409:
                return False
            raise

    def batch_save(self, collection, docs):
        """Bulk upsert (KV batch_save endpoint). ``docs`` may carry _key."""
        if not docs:
            return []
        _resp, content = rest.simpleRequest(
            self._url(collection, "/batch_save"),
            sessionKey=system_key(self.session_key), method="POST",
            jsonargs=json.dumps(list(docs)), raiseAllErrors=True,
        )
        return json.loads(content) if content else []

    def delete(self, collection, key):
        rest.simpleRequest(
            self._url(collection, "/" + _enc_key(key)),
            sessionKey=system_key(self.session_key), method="DELETE", raiseAllErrors=True,
        )

    def delete_query(self, collection, query):
        rest.simpleRequest(
            self._url(collection), sessionKey=system_key(self.session_key), method="DELETE",
            getargs={"query": json.dumps(query)}, raiseAllErrors=True,
        )


def _enc_key(key):
    # KV _key goes in the URL path; keep it simple + safe. Keys we mint are
    # sha1 hex / boundary strings / "kind:ref:target" — urlencode the unsafe bits.
    from urllib.parse import quote
    return quote(str(key), safe="")


def demo():
    """Offline self-check: URL + arg construction only, no network."""
    kv = KVStore("SK", app="rst_splunk_ai_copilot", owner="nobody")
    assert kv._url("copilot_reports") == (
        "/servicesNS/nobody/rst_splunk_ai_copilot"
        "/storage/collections/data/copilot_reports"
    )
    assert kv._url("c", "/batch_save").endswith("/data/c/batch_save")
    # keys with ':' (outbox ref) must be path-safe
    assert _enc_key("report:2026-07-11:t1") == "report%3A2026-07-11%3At1"
    assert _enc_key("plain") == "plain"
    print("copilot_kvstore self-check OK")


if __name__ == "__main__":
    demo()
