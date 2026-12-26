# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Analysis archive — persist investigation / triage / incident results to KV for
later review. Best-effort: any KV hiccup degrades to "not recorded", never fails
the analysis response. Owner isolation + TTL mirror the conversation store.

Splunk port of the Elastic analysis_store.py (ES index -> copilot_analysis KV;
the async ES calls -> injected KVStore). The full result is JSON-serialized into
the `payload` field; a few derived fields (title/summary/severity/subject) are
stored alongside for a cheap list view. TTL cleanup runs from copilot_tick.

Pure `_derive` + validation carry no Splunk import, so `python copilot_analysis.py`
self-checks offline against a fake KV.
"""

from __future__ import annotations

import json
import logging
import re
import time
import uuid

from copilot_severity import SEVERITY_ORDER, max_severity, normalize  # noqa: F401  (re-exported)

logger = logging.getLogger(__name__)

COLL = "copilot_analysis"
_DEFAULT_TTL_DAYS = 30
_SUMMARY_FIELDS = ("id", "kind", "created_at", "title", "summary", "severity", "subject", "masking_mode")


def _ttl_seconds():
    return _DEFAULT_TTL_DAYS * 86400


def _clip(s, n):
    return (str(s) if s is not None else "")[:n]


def _title(s, n=40):
    """A list title of at most n characters: English cut back to a word
    boundary, any cut marked with an ellipsis (CJK cuts at a character).
    Exactly n characters is cut too: archives before 2.0.17 hard-cut at n with
    no ellipsis, and the UI (analysisFollowUp.clippedTitle) reads a stored title
    of exactly n characters as one of those."""
    s = str(s).strip() if s is not None else ""
    if len(s) < n:
        return s
    head = s[:n - 1]
    if head[-1:].isascii() and head[-1:].isalnum() and s[n - 1:n].isascii() and s[n - 1:n].isalnum():
        cut = head.rfind(" ")
        if cut > n // 2:
            head = head[:cut]
    return head.rstrip(" +-/–—,;:") + "…"  # no dangling "Download +…"


def _max_severity(sevs):
    # unknown="info": this feeds the archive LIST VIEW, so an unrecognized value
    # must not inflate the dashboard. (copilot_notify deliberately picks "high"
    # for the same input — it's deciding whether to page someone.)
    return max_severity(sevs, unknown="info")


def _derive(kind, doc):
    """Cheap list-view fields from a result doc. Defensive: any field may be
    missing / wrong-typed (callers pass raw handler output)."""
    if not isinstance(doc, dict):
        doc = {}
    if kind == "triage":
        clusters = doc.get("clusters") if isinstance(doc.get("clusters"), list) else []
        total = doc.get("total_clusters")
        n = total if isinstance(total, int) else len(clusters)
        top = clusters[0] if clusters and isinstance(clusters[0], dict) else {}
        return {
            "title": f"分诊 {n} 个聚类",
            "summary": _clip(top.get("recommendation"), 400),
            "severity": _max_severity([c.get("severity") for c in clusters if isinstance(c, dict)]),
            "subject": {"type": "triage", "value": f"{n} clusters"},
        }
    if kind == "explain":
        sev = doc.get("severity")
        return {
            "title": _title(doc.get("log_type") or doc.get("summary")) or "unknown",
            "summary": _clip(doc.get("summary"), 400),
            "severity": normalize(sev, unknown="info"),
            "subject": {"type": "log", "value": _clip(doc.get("log_type"), 120)},
        }
    # investigation / incident share the same shape
    assets = doc.get("affected_assets") if isinstance(doc.get("affected_assets"), list) else []
    first = assets[0] if assets and isinstance(assets[0], dict) else {}
    sev = doc.get("severity")
    return {
        "title": _title(doc.get("alert_type") or doc.get("summary")) or "unknown",
        "summary": _clip(doc.get("summary"), 400),
        "severity": normalize(sev, unknown="info"),
        "subject": {"type": _clip(first.get("type"), 20) or "unknown", "value": _clip(first.get("id"), 120)},
    }


def record(kv, kind, doc, owner=None, masking_mode=None, parent_id=None, source_alert=None):
    """Persist one analysis result. Best-effort — returns the record id, or None
    if the KV write failed (the caller must NOT let this break its response).
    An investigation keeps the alert it ran on (``source_alert``) so a follow-up
    question can be asked on it later (op=followup), and a follow-up names the
    record it continues (``parent_id``)."""
    rec_id = uuid.uuid4().hex
    derived = _derive(kind, doc)
    rec = {
        "_key": rec_id, "id": rec_id, "kind": kind,
        "created_at": time.time(), "owner": owner or "",
        "masking_mode": masking_mode or "",
        "payload": json.dumps(doc, ensure_ascii=False),
        **derived,
        "subject": json.dumps(derived["subject"], ensure_ascii=False),  # KV can't store a dict
    }
    if parent_id:
        rec["parent_id"] = parent_id
    if source_alert:
        rec["source_alert"] = source_alert
    try:
        kv.insert(COLL, rec)
        return rec_id
    except Exception:
        return None


def _owner_matches(entry_owner, owner):
    if not owner or not entry_owner:
        return True
    return entry_owner == owner


def _row_summary(r):
    out = {}
    for k in _SUMMARY_FIELDS:
        v = r.get(k)
        if k == "subject" and isinstance(v, str):
            try:
                v = json.loads(v)
            except (TypeError, ValueError):
                v = {}
        out[k] = v
    return out


_SCAN_MAX = 500


# Kind labels in both UI languages (mirror frontend/src/locales/analysis.ts),
# so a search for what the list shows matches in either language.
_KIND_TERMS = {
    "investigation": "调查 Investigation",
    "triage": "分诊 Triage",
    "explain": "结果解读 Result readout",
    "incident": "事件报告 Incident report",
}


def _triage_n(row):
    """Cluster count of a raw triage KV row: subject is "N clusters" (stored as
    JSON text), older rows only carry it in the title."""
    n = re.search(r"\d+", str(row.get("subject") or "") + str(row.get("title") or ""))
    return n.group() if n else None


def report_title(row):
    """Title for the (Chinese-only) ops report. Triage is rebuilt from the count
    so it never depends on how the title was stored."""
    n = _triage_n(row) if row.get("kind") == "triage" else None
    return f"分诊 {n} 个聚类" if n else str(row.get("title") or "").strip()


def _matches(row, needle):
    hay = " ".join(str(row.get(k) or "") for k in ("title", "summary", "subject"))
    kind = row.get("kind")
    hay += " " + _KIND_TERMS.get(kind, "")
    if kind == "triage":
        # The UI re-renders the title (triageTitle / triageTitleOne): match what
        # it shows in both languages, also for old rows stored as "N 个 cluster 分诊".
        n = _triage_n(row)
        if n:
            hay += f" Triage of {n} clusters Triage of {n} cluster 分诊 {n} 个聚类"
    return needle in hay.lower()


def list_records(kv, kind=None, limit=50, owner=None, before=None, q=None, before_key=None):
    """Recent records (newest first) within TTL. `owner` filters to one user's
    analyses; None = all (admin). `before` = cursor (created_at, exclusive) for
    paging; `q` = case-insensitive substring over title / summary / subject.
    The cursor is (created_at, _key), the same order the page is sorted in:
    `before_key` (the last row's id) keeps a record that shares the boundary
    row's exact timestamp; without it the cursor is created_at alone, as before.

    `total` counts everything matching the filter (not just this page) so the
    page can say 「还有 N 条」 — the Elastic 版 contract. ponytail: one bounded scan
    (_SCAN_MAX rows within TTL) and filter in Python; KV has no LIKE and the
    archive is TTL-bounded to 30 days anyway."""
    cutoff = time.time() - _ttl_seconds()
    query = {"created_at": {"$gte": cutoff}}
    if kind:
        query["kind"] = kind
    if owner:
        query["owner"] = owner
    try:
        rows = kv.query(COLL, query=query, sort="-created_at", limit=_SCAN_MAX)
    except Exception:
        logger.exception("analysis list_records query failed (q=%s)", query)
        return {"total": 0, "records": []}
    # Newest first, deterministic: KV sorts by created_at, this also breaks ties
    # by _key and holds even if a KV backend ignores the sort.
    rows.sort(key=lambda r: (_num(r.get("created_at")), str(r.get("_key") or "")), reverse=True)
    needle = (q or "").strip().lower()
    if needle:
        rows = [r for r in rows if _matches(r, needle)]
    total = len(rows)
    if before is not None:
        rows = [r for r in rows if _before(r, before, before_key)]
    page = rows[: max(1, min(limit, 200))]
    return {"total": total, "records": [_row_summary(r) for r in page]}


def _before(row, ts, key):
    t = _num(row.get("created_at"))
    return t < ts or (key is not None and t == ts and str(row.get("_key") or "") < str(key))


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def get_record(kv, rec_id, owner=None):
    """One full record (payload parsed back to a dict). Owner-isolated + TTL."""
    r = kv.get(COLL, rec_id)  # KVUnavailable propagates: a retry, not "no such record"
    if not r or not _owner_matches(r.get("owner"), owner):
        return None
    try:
        if time.time() - float(r.get("created_at") or 0) > _ttl_seconds():
            return None
    except (TypeError, ValueError):
        pass
    out = _row_summary(r)
    out["owner"] = r.get("owner") or None
    out["parent_id"] = r.get("parent_id") or None
    out["source_alert"] = r.get("source_alert") or None
    try:
        out["payload"] = json.loads(r.get("payload") or "{}")
    except (TypeError, ValueError):
        out["payload"] = {}
    # the Elastic edition contract: `degraded` = the analysis ran on the fallback engine.
    out["degraded"] = bool(isinstance(out["payload"], dict) and out["payload"].get("degraded"))
    return out


def tick_ttl(kv, session_key):
    """TICK_JOB entry: purge records past the TTL so the archive stays bounded."""
    cutoff = time.time() - _ttl_seconds()
    try:
        kv.delete_query(COLL, {"created_at": {"$lt": cutoff}})
        return True
    except Exception:
        return False


def demo():
    # _derive: investigation
    d = _derive("investigation", {"alert_type": "暴力破解", "severity": "high",
                                  "summary": "SSH 爆破", "affected_assets": [{"type": "host", "id": "db01"}]})
    assert d["title"] == "暴力破解" and d["severity"] == "high"
    assert d["subject"] == {"type": "host", "value": "db01"}, d["subject"]
    # _derive: triage max severity across clusters
    d2 = _derive("triage", {"clusters": [{"severity": "low", "recommendation": "观察"},
                                         {"severity": "critical"}], "total_clusters": 2})
    assert d2["severity"] == "critical" and "分诊 2 个聚类" == d2["title"], d2
    # _derive: explain
    d3 = _derive("explain", {"log_type": "SSH 认证日志", "severity": "high",
                             "summary": "root 登录失败", "indicators": ["1.2.3.4"]})
    assert d3["title"] == "SSH 认证日志" and d3["severity"] == "high", d3
    assert d3["subject"] == {"type": "log", "value": "SSH 认证日志"}, d3["subject"]
    # defensive: garbage doc
    assert _derive("investigation", None)["title"] == "unknown"
    # report_title: triage from the count (subject, else old title); others as stored
    assert report_title({"kind": "triage", "title": "x", "subject": '{"type": "triage", "value": "4 clusters"}'}) == "分诊 4 个聚类"
    assert report_title({"kind": "triage", "title": "7 个 cluster 分诊"}) == "分诊 7 个聚类"   # old rows
    assert report_title({"kind": "investigation", "title": " 扫描 "}) == "扫描"

    # fake KV round-trip
    class FakeKV:
        def __init__(self): self.rows = {}
        def insert(self, coll, doc): self.rows[doc["_key"]] = dict(doc)
        def get(self, coll, key): return self.rows.get(key)
        def query(self, coll, query=None, sort=None, limit=None):
            rows = list(self.rows.values())
            if query and "kind" in query:
                rows = [r for r in rows if r.get("kind") == query["kind"]]
            rows.sort(key=lambda r: -r["created_at"])
            return rows[:limit]
        def delete_query(self, coll, query):
            lt = query["created_at"]["$lt"]
            self.rows = {k: r for k, r in self.rows.items() if r["created_at"] >= lt}

    kv = FakeKV()
    rid = record(kv, "investigation", {"alert_type": "扫描", "severity": "medium"}, owner="alice", masking_mode="cloud")
    assert rid and kv.get(COLL, rid)["kind"] == "investigation"
    lst = list_records(kv, owner="alice")
    assert lst["total"] == 1 and lst["records"][0]["title"] == "扫描"
    assert isinstance(lst["records"][0]["subject"], dict)  # subject parsed back
    full = get_record(kv, rid, owner="alice")
    assert full["payload"]["alert_type"] == "扫描"  # payload round-trips to dict
    assert get_record(kv, rid, owner="bob") is None  # owner isolation
    assert full["degraded"] is False and full["owner"] == "alice"

    # q + before paging: total counts the whole match, page honours the cursor
    rid2 = record(kv, "triage", {"clusters": [{"severity": "high", "recommendation": "封禁 IP"}]})
    kv.rows[rid2]["created_at"] = kv.rows[rid]["created_at"] - 5
    assert list_records(kv, q="扫描")["total"] == 1
    assert list_records(kv, q="封禁")["records"][0]["id"] == rid2
    assert list_records(kv, q="triage of 1")["records"][0]["id"] == rid2  # English UI title
    assert list_records(kv, q="investigation")["records"][0]["id"] == rid
    paged = list_records(kv, limit=1)
    assert paged["total"] == 2 and paged["records"][0]["id"] == rid
    nxt = list_records(kv, limit=1, before=paged["records"][0]["created_at"])
    assert nxt["total"] == 2 and nxt["records"][0]["id"] == rid2
    kv.rows.pop(rid2)

    # TTL purge
    kv.rows[rid]["created_at"] = time.time() - _ttl_seconds() - 10
    tick_ttl(kv, "SK")
    assert kv.get(COLL, rid) is None
    print("copilot_analysis self-check OK")


if __name__ == "__main__":
    demo()
