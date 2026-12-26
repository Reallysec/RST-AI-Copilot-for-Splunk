# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Real-time alert feed over Splunk ES notable events (the Elastic edition ``alerts/store.py``
equivalent).

the Elastic edition ingests Kibana alerts into its own ``.rst_copilot_alerts`` index and reads
that. Splunk already has the store: ``index=notable`` (Enterprise Security).
So there is no ingest loop and no copy — every read is a oneshot search over the
notable index, normalized to the same alert shape the Elastic edition frontend consumes
(``RealtimeAlert`` in ``lib/api/alerts.ts``).

Field mapping (ES notable → unified alert):
  rule_name / search_name / rule_title  → rule_name      urgency → severity
  event_id / source_event_id / ES-computed id → alert_id
  RBA risk_object (+ risk_object_type) / dest / src / user / … / host → subject
No ES installed (dev box): ``[alerts] index=`` in copilot.conf points the feed at
any index; rule_name falls back to sourcetype and urgency to ``medium`` so the
page still renders something to look at.
"""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

import copilot_severity
import copilot_triage

DEFAULT_INDEX = "notable"
MAX_LIMIT = 200
# 主体字段的优先序：ES notable 里 dest 是最常见的「出事的那台」。
SUBJECT_FIELDS = ("dest", "src", "user", "host", "src_ip", "dest_ip")
# notable（index=notable，或带风险对象）的 host 是写它的搜索头，不是主体：那时 host
# 排最后，别的都没有才用（同 copilot_triage._is_notable）。[alerts] 指向普通索引时
# host 是打日志的那台，位置不变。
_NOT_NOTABLE = ('lower(index)!="notable" AND isnull(risk_object) AND isnull(normalized_risk_object) '
                "AND isnull(all_risk_objects)")
# 非空白值的下标；类型里有 user 即 user，全是 system 才 system（同 risk_entity）。
_NONBLANK = '"[[:graph:]]"'


def subject_evals(fallback: str = "null()") -> str:
    """``| eval subject_field=… | eval subject_value=…``：RBA 风险 notable 先取风险
    对象（按 risk_object_type 记成 user / dest，与分诊 copilot_triage.risk_entity
    同一规则），再按 SUBJECT_FIELDS。都没有时取 ``fallback``。"""
    f_cases, v_cases = [], []
    for field, type_field in copilot_triage.RISK_OBJECT_FIELDS:
        cond = f"isnotnull(mvfind({field}, {_NONBLANK})) AND isnotnull(mvfind({type_field}, {_NONBLANK}))"
        f_cases.append(f"{cond}, case("
                       f'isnotnull(mvfind({type_field}, "(?i)^[[:space:]]*user[[:space:]]*$")), "user", '
                       f'isnull(mvfind({type_field}, "(?i)^(?![[:space:]]*(?:system)?[[:space:]]*$)")), "dest", '
                       f'true(), "{field}")')
        v_cases.append(f"{cond}, mvindex({field}, mvfind({field}, {_NONBLANK}))")
    for f in SUBJECT_FIELDS:
        cond = f"isnotnull({f}) AND {_NOT_NOTABLE}" if f == "host" else f"isnotnull({f})"
        f_cases.append(f'{cond}, "{f}"')
        v_cases.append(f"{cond}, mvindex({f},0)")
    f_cases.append('isnotnull(host), "host"')
    v_cases.append("isnotnull(host), mvindex(host,0)")
    return (f"| eval subject_field=case({', '.join(f_cases)}, true(), {fallback})"
            f"| eval subject_value=case({', '.join(v_cases)}, true(), {fallback})")


_URGENCY_ALIAS = {"informational": "info", "unknown": "info"}


def index_name(conf: dict | None) -> str:
    v = ((conf or {}).get("index") or "").strip()
    return v or DEFAULT_INDEX


# ── ES notable write-back (P0-A) ─────────────────────────────────────
# ES `notable_update` REST: status is a numeric id; names here are what
# Incident Review shows, ids are ES defaults (customers can add more — those
# pass through as digits).
NOTABLE_STATUS = {"unassigned": 0, "new": 1, "in_progress": 2, "pending": 3, "resolved": 4, "closed": 5}
NOTABLE_URGENCIES = ("informational", "low", "medium", "high", "critical")
NOTABLE_UPDATE_PATH = "/services/notable_update"
MAX_NOTABLE_BATCH = 100
# What a write-back checks before it sends (ES installed, custom end statuses,
# the current-state searches) shares this many seconds, so the notable_update
# call starts by then (splunkd's web timeout is 30).
STATE_READ_TIMEOUT = 20
ES_APP_PATH = "/servicesNS/-/-/apps/local/SplunkEnterpriseSecuritySuite?output_mode=json"
REVIEW_STATUSES_PATH = "/services/alerts/reviewstatuses?count=0&search=status_type%3Dnotable&output_mode=json"
# Write-back choices when ES's own list can't be read: the ES defaults (0 Unassigned
# is not something to write back).
DEFAULT_REVIEW_STATUSES = [
    {"id": "1", "label": "New", "end": False}, {"id": "2", "label": "In Progress", "end": False},
    {"id": "3", "label": "Pending", "end": False}, {"id": "4", "label": "Resolved", "end": True},
    {"id": "5", "label": "Closed", "end": True},
]


def es_app_installed(session_key, timeout=None) -> bool:
    """The ES app itself is there (so are its search macros). Never raises;
    past `timeout` seconds it answers False."""
    import splunk.rest as rest
    try:
        rest.simpleRequest(ES_APP_PATH, sessionKey=session_key, method="GET", raiseAllErrors=True,
                           **({"timeout": timeout} if timeout else {}))
        return True
    except Exception:  # noqa: BLE001 — 404 = not installed
        return False


def parse_review_statuses(content) -> list[dict]:
    """GET alerts/reviewstatuses (status_type=notable) → [{id, label, end}] the
    write-back dialog offers: enabled, visible, not 0 Unassigned, by id."""
    def on(v):
        return str(v).strip().lower() in ("1", "true")
    out = []
    for e in (json.loads(content) or {}).get("entry") or []:
        c = e.get("content") or {}
        sid = str(e.get("name") or "").strip()
        if not sid.isdigit() or sid == "0" or on(c.get("disabled")) or on(c.get("hidden")):
            continue
        out.append({"id": sid, "label": str(c.get("label") or sid), "end": on(c.get("end"))})
    return sorted(out, key=lambda s: int(s["id"]))


def notable_update_body(event_ids, *, status=None, urgency=None, comment=None, owner=None,
                        disposition=None) -> dict:
    """Form dict for ES notable_update, in the shape splunk.rest.simpleRequest
    encodes: `ruleUIDs` is a list → one `ruleUIDs=` pair per id (ES multi-value
    field); every other field only when given. Raises ValueError on bad input
    so the handler can turn it into ArgValidation."""
    ids = [str(i).strip() for i in (event_ids or []) if str(i).strip()]
    if not ids:
        raise ValueError("event_ids is required")
    if any("`" in i for i in ids):
        raise ValueError("event_ids must not contain a backtick")
    if len(ids) > MAX_NOTABLE_BATCH:
        raise ValueError(f"at most {MAX_NOTABLE_BATCH} notables per call")
    body: dict = {"ruleUIDs": ids}
    if status not in (None, ""):
        st = str(status).strip().lower()
        if st.isdigit():
            body["status"] = st
        elif st in NOTABLE_STATUS:
            body["status"] = str(NOTABLE_STATUS[st])
        else:
            raise ValueError(f"unknown status: {status}")
    if urgency not in (None, ""):
        u = str(urgency).strip().lower()
        if u not in NOTABLE_URGENCIES:
            raise ValueError(f"unknown urgency: {urgency}")
        body["urgency"] = u
    if comment:
        body["comment"] = str(comment)[:4000]
    if owner:
        body["newOwner"] = str(owner).strip()
    if disposition not in (None, ""):
        # ES 8 reviewstatuses.conf: [disposition:N] (3 = False Positive - Incorrect
        # Analytic Logic); ES checks it against the enabled set itself.
        d = str(disposition).strip().lower()
        d = "disposition:" + d if d.isdigit() else d
        if not (d.startswith("disposition:") and d[12:].isdigit()):
            raise ValueError(f"unknown disposition: {disposition}")
        body["disposition"] = d
    if len(body) == 1:
        raise ValueError("nothing to update")
    return body


def notable_update_url(conf: dict | None) -> str:
    """Override for test rigs without ES (`copilot.conf [alerts]
    notable_update_url = http://127.0.0.1:18089/services/notable_update`)."""
    v = ((conf or {}).get("notable_update_url") or "").strip()
    return v or NOTABLE_UPDATE_PATH


def _spl_str(v: str) -> str:
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _epoch(iso: str | None) -> float | None:
    if not iso:
        return None
    try:
        d = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.timestamp()


def _iso(epoch) -> str:
    try:
        return datetime.fromtimestamp(float(epoch), tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except (TypeError, ValueError, OSError):
        return ""


def _time_clause(since: str | None, until: str | None, before: str | None, *, default: str = "-24h") -> str:
    lo = _epoch(since)
    hi = _epoch(before) or _epoch(until)
    parts = [f"earliest={int(lo)}" if lo else f"earliest={default}"]
    parts.append(f"latest={int(hi)}" if hi else "latest=now")
    return " ".join(parts)


# ES 8 的 notable 没有 event_id 字段，Incident Review 在搜索时用 SA-Utils 的
# `get_event_id_meval` 现算：source_event_id，否则 <indexer_guid>@@index@@md5(_time._raw)。
# notable_update 只认这个形状（别的一律 400 Invalid rule_id），所以照抄同一个式子。
# 分诊的「从索引拉」也用它（copilot_triage_handler._fetch_alerts）。
NOTABLE_COMPUTED_ID = 'replace(_bkt, ".*~(.+)", "\\1")."@@".index."@@".md5(_time._raw)'

# ES installed + index=notable: the raw notable has no urgency / status / owner —
# Incident Review computes the CURRENT ones with these global ES macros (KV
# incident_review_lookup + urgency_lookup). Same chain here, before _NORMALIZE
# (which then takes urgency as severity and re-derives rule_id). Adds status_label,
# status_end, disposition_label. Without ES the macros don't exist: never added.
ES_LIVE = "| eval `get_event_id_meval`, rule_id=event_id | `get_current_status` | `get_urgency` "

# eval 块：把 notable 字段归一化成统一形状。列表 / 详情 / 统计三条 SPL 共用。
_NORMALIZE = (
    "| eval rule_name=coalesce(rule_name, search_name, rule_title, sourcetype)"
    "| eval rule_id=coalesce(search_name, rule_name)"
    '| eval severity=lower(coalesce(urgency, severity, "medium"))'
    # 非 notable 的源（dev 机的 [alerts] index=）沿用 _cd@_time —— 老处置记录按它存的。
    '| eval alert_id=coalesce(event_id, source_event_id, if(index="notable", '
    f'{NOTABLE_COMPUTED_ID}, _cd."@"._time))'
    # output_mode=json 把 _time 格式化成 ISO 串；epoch 要另起一个字段带出来。
    "| eval ts=_time, its=_indextime"
    + subject_evals()
)


def _filters(severity: str | None, rule: str | None) -> str:
    out = []
    if severity == "info":
        # ES get_urgency yields informational / unknown; rows + stats fold them into info.
        out.append('| search (severity="info" OR severity="informational" OR severity="unknown")')
    elif severity:
        out.append(f"| search severity={_spl_str(severity)}")
    if rule:
        pat = _spl_str("*" + rule.replace("*", "").replace("?", "") + "*")
        out.append(f"| search (rule_name={pat} OR rule_id={pat})")
    return "".join(out)


def list_spl(index: str, *, limit: int, severity: str | None, rule: str | None,
             since: str | None, until: str | None, before: str | None, es_live: bool = False) -> str:
    limit = max(1, min(int(limit or 50), MAX_LIMIT))
    # 事件搜索天然按时间倒序，head 拿到 limit 条就停 —— 不加 sort，全时段（前端
    # 「全部时间」= 不传 since）也只扫到够数为止。
    return (
        f"search index={_spl_str(index)} {_time_clause(since, until, before, default='0')} "
        f"{ES_LIVE if es_live else ''}{_NORMALIZE}{_filters(severity, rule)}"
        f"| head {limit}"
        "| fields ts its _cd index alert_id rule_id rule_name severity "
        "subject_field subject_value status owner status_label status_end disposition_label"
    )


def get_spl(index: str, alert_id: str, es_live: bool = False) -> str:
    # A oneshot row only carries the search-time KV fields its SPL names (measured
    # on 10.4.1), so the detail view and the investigation it feeds would lose
    # signature/src/user on a non-indexed source. `fields *` names them all.
    return _get_spl(index, alert_id, es_live) + "| fields *"


def _get_spl(index: str, alert_id: str, es_live: bool = False) -> str:
    """One alert by id. ``_cd@_time`` and ES ``…@@time<epoch>`` ids carry their
    own time, so the scan is two seconds wide instead of the whole index. Other
    ES ids (``guid@@index@@md5``) are computed at search time, not stored, so they
    can only be matched after normalizing."""
    norm = (ES_LIVE if es_live else "") + _NORMALIZE
    if "@@" in alert_id:
        tail = alert_id.rsplit("@@", 1)[1]
        if tail.startswith("time") and tail[4:].isdigit():
            t = int(tail[4:])
            tr = f"earliest={t - 1} latest={t + 2}"
        else:
            tr = "earliest=-90d latest=now"
        return (
            f"search index={_spl_str(index)} {tr} "
            f"{norm}| where alert_id={_spl_str(alert_id)}| head 1"
        )
    if "@" in alert_id and alert_id.split("@", 1)[1].replace(".", "", 1).isdigit():
        cd, ts = alert_id.split("@", 1)
        t = float(ts)
        return (
            f"search index={_spl_str(index)} earliest={int(t) - 1} latest={int(t) + 2} "
            f"{norm}| where _cd={_spl_str(cd)}| head 1"
        )
    return (
        f"search index={_spl_str(index)} earliest=-90d latest=now event_id={_spl_str(alert_id)} "
        f"{norm}| head 1"
    )



# 分诊整簇写回带固定备注，同一 notable 写两次 ES 就记两条一样的 note（ES 8.7
# Mission Control mc_notes）。写之前按 Incident Review 的口径读当前状态，已经是
# 要写的值的 id 不再发（skip_unchanged）。只用在真 ES 上：替身没有这些宏。
# ES notable event_id: <guid>@@<index>@@<time<epoch> | md5>. A backtick would
# expand as a macro inside the where in(...) below, so it never passes.
# Not loosened for a bare source_event_id: ES 8 fills it with this same shape
# (Incident Review's get_event_id_meval = coalesce(source_event_id, computed)),
# and on esv (ES 8.7, 365 days) all 30 notables — correlation, RBA and manual
# findings — have it with an @@time tail. An id another writer set without
# "@@" is refused before sending (notable_ids_not_es) rather than guessed at.
ES_EVENT_ID = re.compile(r"^[^@`\s]+@@[^@`\s]+@@[^@`\s]+$")
STATE_LOOKBACK = "-90d"


def _id_epoch(event_id: str) -> int | None:
    tail = event_id.rsplit("@@", 1)[1] if "@@" in event_id else ""
    return int(tail[4:]) if tail.startswith("time") and tail[4:].isdigit() else None


def notable_state_spls(event_ids, index: str = DEFAULT_INDEX) -> list[str]:
    """Searches for the current ES review state of these notables: event_id
    status status_label status_end disposition disposition_label urgency owner.
    ``@@time<epoch>`` ids (what ES 8 writes) go in one search over their own
    [t-1, t+2] windows, merged where they touch; any other ES id can only be
    matched after computing it, so those get a second search over the last
    90 days. Ids not shaped like ES ids are not searched for."""
    ids = list(dict.fromkeys(str(i) for i in event_ids if ES_EVENT_ID.match(str(i))))
    timed = [i for i in ids if _id_epoch(i) is not None]
    other = [i for i in ids if _id_epoch(i) is None]
    out = []
    if timed:
        windows: list[list[int]] = []
        for t in sorted(_id_epoch(i) for i in timed):
            if windows and t - 1 <= windows[-1][1]:
                windows[-1][1] = t + 2
            else:
                windows.append([t - 1, t + 2])
        tr = "(" + " OR ".join(f"(earliest={lo} latest={hi})" for lo, hi in windows) + ")"
        out.append(_state_spl(index, tr, timed))
    if other:
        out.append(_state_spl(index, f"earliest={STATE_LOOKBACK} latest=now", other))
    return out


def _state_spl(index: str, time_range: str, ids: list[str]) -> str:
    return (
        f"search index={_spl_str(index)} {time_range} "
        "| eval `get_event_id_meval`, rule_id=event_id"
        f"| where in(event_id, {', '.join(_spl_str(i) for i in ids)})"
        "| `get_current_status` | `get_urgency` "
        "| dedup event_id | fields event_id status status_label status_end disposition "
        "disposition_label urgency owner"
    )


def row_to_state(row: dict) -> dict:
    """A notable_state_spls row → what the triage page shows on a loaded run."""
    return {
        "event_id": str(row.get("event_id") or ""),
        "status": str(row.get("status") or ""),
        "status_label": str(row.get("status_label") or ""),
        "status_end": str(row.get("status_end") or "").lower() in ("1", "true"),
        "disposition": str(row.get("disposition") or ""),
        "disposition_label": str(row.get("disposition_label") or ""),
    }


def unchanged_ids(body: dict, rows: list[dict]) -> set:
    """Ids whose current ES state already equals every state field in `body`
    (status / disposition / urgency / newOwner). A comment alone is not state:
    a body without any of those never matches, and neither does an id ES
    returned no row for."""
    want = {k: str(body[k]).strip().lower() for k in ("status", "disposition", "urgency") if k in body}
    if "newOwner" in body:
        want["owner"] = str(body["newOwner"]).strip().lower()
    if not want:
        return set()
    out = set()
    for r in rows or []:
        if all(str(r.get(k) or "").strip().lower() == v for k, v in want.items()):
            out.add(str(r.get("event_id") or ""))
    return out & {str(i) for i in body.get("ruleUIDs") or []}

def histogram_span(since: str | None, until: str | None) -> str:
    lo, hi = _epoch(since), _epoch(until) or time.time()
    if not lo:
        return "1h"
    hours = (hi - lo) / 3600
    if hours <= 0:
        return "1h"
    if hours <= 3:
        return "5m"
    if hours <= 48:
        return "1h"
    return "1d"


def stats_spl(index: str, *, rule: str | None, since: str | None, until: str | None,
              es_live: bool = False) -> str:
    # 一条搜索算完四张卡的料：按时间桶 × 严重度 × 规则 × 主体计数，Python 里再折叠。
    # notable 的规则数和主体数都是几十量级，这个笛卡尔积很小。
    return (
        f"search index={_spl_str(index)} {_time_clause(since, until, None)} "
        f"{ES_LIVE if es_live else ''}{_NORMALIZE}{_filters(None, rule)}"
        f"| bin _time span={histogram_span(since, until)}"
        "| stats count by _time severity rule_name subject_value"
        "| eval ts=_time"
    )


def row_to_alert(row: dict, index: str) -> dict:
    sev = str(row.get("severity") or "").lower()
    sev = _URGENCY_ALIAS.get(sev, sev)
    return {
        "alert_id": str(row.get("alert_id") or ""),
        "rule_id": str(row.get("rule_id") or ""),
        "rule_name": str(row.get("rule_name") or "未命名规则"),
        "severity": copilot_severity.normalize(sev, unknown="info"),
        "@timestamp": _iso(row.get("ts")),
        "subject_field": row.get("subject_field") or None,
        "subject_value": row.get("subject_value") or None,
        "origin": "poll",
        "source_index": str(row.get("index") or index),
        "source_id": str(row.get("_cd") or ""),
        "summary": "",
        "ingested_at": _iso(row.get("its")) if row.get("its") else "",
        "status": row.get("status") or None,
        "owner": row.get("owner") or None,
        # ES current review state (ES_LIVE); absent without ES.
        "status_label": row.get("status_label") or None,
        "status_end": str(row.get("status_end") or "").lower() in ("1", "true"),
        "disposition_label": row.get("disposition_label") or None,
    }


def row_to_detail(row: dict, index: str) -> dict:
    a = row_to_alert(row, index)
    raw = {}
    txt = row.get("_raw")
    if isinstance(txt, str) and txt.startswith("{"):
        try:
            raw = json.loads(txt)
        except ValueError:
            raw = {}
    if not raw:
        # notable 的 _raw 是 k=v 串；直接把已抽取的字段当 raw 给前端看。
        raw = {k: v for k, v in row.items() if not k.startswith("_") or k in ("_time", "_raw")}
    a["raw"] = raw
    return a


def fold_stats(rows: list[dict], *, since: str | None, until: str | None) -> dict:
    """``stats count by _time severity rule_name subject_value | eval ts=_time`` → the Elastic edition ``stats()``
    shape, with zero-filled time buckets like ES ``extended_bounds``."""
    by_sev: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    by_subject: dict[str, int] = {}
    over: dict[int, int] = {}
    total = 0
    for r in rows:
        try:
            n = int(float(r.get("count") or 0))
            t = int(float(r.get("ts") or 0))
        except (TypeError, ValueError):
            continue
        total += n
        sev = str(r.get("severity") or "").lower()
        sev = copilot_severity.normalize(_URGENCY_ALIAS.get(sev, sev), unknown="info")
        by_sev[sev] = by_sev.get(sev, 0) + n
        rule = str(r.get("rule_name") or "")
        by_rule[rule] = by_rule.get(rule, 0) + n
        subj = str(r.get("subject_value") or "")
        if subj:
            by_subject[subj] = by_subject.get(subj, 0) + n
        over[t] = over.get(t, 0) + n

    span_s = {"5m": 300, "1h": 3600, "1d": 86400}[histogram_span(since, until)]
    lo = _epoch(since) or (time.time() - 86400)
    hi = _epoch(until) or time.time()
    lo_b = int(lo // span_s * span_s)
    buckets = []
    t = lo_b
    while t <= hi:
        buckets.append({"ts": _iso(t), "count": over.pop(t, 0)})
        t += span_s
    for t, n in sorted(over.items()):  # 落在边界外的桶（时区/取整）也别丢
        buckets.append({"ts": _iso(t), "count": n})
    buckets.sort(key=lambda b: b["ts"])

    def _top(d: dict[str, int], n: int = 10) -> list[dict]:
        return [{"key": k, "count": v} for k, v in sorted(d.items(), key=lambda kv: -kv[1])[:n]]

    return {
        "total": total,
        "by_severity": _top(by_sev, 10),
        "by_rule": _top(by_rule),
        "by_subject": _top(by_subject),
        "over_time": buckets,
    }


def demo():
    spl = list_spl("notable", limit=5, severity="high", rule='a"b', since="2026-01-01T00:00:00Z", until=None, before=None)
    assert "index=\"notable\"" in spl and "earliest=" in spl and 'severity="high"' in spl and "| head 5" in spl
    assert "\\\"" in spl  # quote escaped inside rule pattern
    assert "_cd=" in get_spl("notable", "12:34@1700000000.000")
    assert "event_id=" in get_spl("notable", "abc-123")
    assert "earliest=1762739876 latest=1762739879" in get_spl("notable", "ab05-f0c2@@notable@@time1762739877")
    assert 'where alert_id="g1@@notable@@d41d8"' in get_spl("notable", "g1@@notable@@d41d8")
    a = row_to_alert({"alert_id": "x", "rule_name": "R", "severity": "informational", "ts": "1700000000", "dest": "h1", "subject_field": "dest", "subject_value": "h1"}, "notable")
    assert a["severity"] == "info" and a["@timestamp"].startswith("2023-11-14T") and a["subject_value"] == "h1"
    s = fold_stats([
        {"ts": "1699999200", "severity": "high", "rule_name": "R", "subject_value": "h1", "count": "2"},
        {"ts": "1700002800", "severity": "low", "rule_name": "Q", "subject_value": "", "count": "1"},
    ], since="2023-11-14T22:00:00Z", until="2023-11-15T02:00:00Z")  # 4h → 1h 桶
    assert s["total"] == 3 and s["by_rule"][0] == {"key": "R", "count": 2} and s["by_subject"] == [{"key": "h1", "count": 2}]
    b = notable_update_body(["e1", "e2"], status="closed", urgency="High", comment="fp")
    assert b == {"ruleUIDs": ["e1", "e2"], "status": "5", "urgency": "high", "comment": "fp"}
    assert notable_update_body(["e1"], status="7")["status"] == "7"
    assert notable_update_body(["e1"], disposition="3")["disposition"] == "disposition:3"
    for bad in ({"status": "bogus"}, {"urgency": "urgent"}, {"disposition": "fp"}, {}):
        try:
            notable_update_body(["e1"], **bad); raise AssertionError(bad)
        except ValueError:
            pass
    assert notable_update_url({"notable_update_url": " http://x/u "}) == "http://x/u" and notable_update_url(None) == NOTABLE_UPDATE_PATH
    assert [b["count"] for b in s["over_time"]] == [2, 1, 0, 0, 0]
    assert histogram_span("2026-01-01T00:00:00Z", "2026-01-01T02:00:00Z") == "5m"
    assert ES_LIVE not in list_spl("notable", limit=5, severity=None, rule=None, since=None, until=None, before=None)
    live = list_spl("notable", limit=5, severity="low", rule=None, since=None, until=None, before=None, es_live=True)
    assert live.index("`get_urgency`") < live.index("severity=lower(") < live.index('search severity="low"')
    info = list_spl("notable", limit=5, severity="info", rule=None, since=None, until=None, before=None, es_live=True)
    assert 'severity="informational"' in info and 'severity="unknown"' in info
    a = row_to_alert({"status": "7", "status_label": "Awaiting Customer", "status_end": "false"}, "notable")
    assert a["status_label"] == "Awaiting Customer" and a["status_end"] is False
    st = parse_review_statuses(json.dumps({"entry": [
        {"name": "7", "content": {"label": "Awaiting Customer", "disabled": "0", "hidden": "0", "end": "0"}},
        {"name": "0", "content": {"label": "Unassigned", "disabled": 0, "hidden": 0}},
        {"name": "5", "content": {"label": "Closed", "disabled": "0", "hidden": "0", "end": "1"}},
        {"name": "6", "content": {"label": "Old", "disabled": "1"}},
        {"name": "8", "content": {"label": "Secret", "hidden": "true"}},
    ]}))
    assert st == [{"id": "5", "label": "Closed", "end": True}, {"id": "7", "label": "Awaiting Customer", "end": False}]
    [q] = notable_state_spls(["a@@notable@@time100", "b@@notable@@time101", "c@@notable@@time200"])
    assert "((earliest=99 latest=103) OR (earliest=199 latest=202))" in q and "-90d" not in q
    assert len(notable_state_spls(["a@@notable@@time100", "g@@notable@@d41d8"])) == 2
    assert notable_state_spls(["0:58@1700000000", "x`y`@@n@@time1"]) == []
    b = notable_update_body(["a", "b", "c"], status="closed", disposition="3", comment="fp")
    assert unchanged_ids(b, [{"event_id": "a", "status": "5", "disposition": "disposition:3"},
                             {"event_id": "b", "status": "5", "disposition": "disposition:1"}]) == {"a"}
    assert unchanged_ids(notable_update_body(["a"], comment="x"), [{"event_id": "a", "status": "5"}]) == set()
    print("copilot_alerts demo ok")


if __name__ == "__main__":
    demo()
