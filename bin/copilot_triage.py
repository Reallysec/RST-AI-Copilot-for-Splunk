# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Alert clustering for batch triage. Groups a flat list of alert dicts into
clusters keyed by (signature, entity) so the LLM rates groups, not individual
alerts."""

import re
from typing import Any

# Candidate field names probed (in order) when the caller doesn't pin group_by.
# Splunk field naming varies by sourcetype / CIM, so we try the common ones.
SIGNATURE_CANDIDATES = (
    "signature", "rule_name", "rule", "alert", "search_name", "savedsearch_name",
    "eventtype", "rule_title", "alert_type", "category", "sourcetype",
)
ENTITY_CANDIDATES = (
    "src_ip", "src", "source.ip", "src_host", "user", "user_name", "username",
    "host", "dest_ip", "dest", "dvc", "account", "client_ip",
)
# On a notable (index=notable, or one carrying a risk object) `host` is the
# search head that wrote it, never the entity: there it is tried last. A raw /
# pasted event keeps it in place — its host is the endpoint that logged it.
_NOTABLE_ENTITY_CANDIDATES = tuple(f for f in ENTITY_CANDIDATES if f != "host") + ("host",)
# ES risk-based alerting: a risk notable is about its risk object, typed by
# risk_object_type (ES 8 findings repeat the pair as entity / entity_type).
# The entity is named by its kind (user / dest) so masking, asset enrichment and
# the investigation hand-off treat it like any CIM user / dest; another type
# keeps the field it came from.
RISK_OBJECT_FIELDS = (("risk_object", "risk_object_type"), ("normalized_risk_object", "risk_object_type"),
                      ("entity", "entity_type"))
RISK_OBJECT_KIND = {"user": "user", "system": "dest"}

MAX_SAMPLES_PER_CLUSTER = 3
SAMPLE_FIELD_CAP = 24
VALUE_CHAR_CAP = 300
# Elastic 版的簇表要「alert_ids / first_seen / last_seen」——从每条告警里挑一个 id 与一个
# 时间戳。Splunk 事件没有统一 id：alert action / notable 带 event_id，搜索结果带
# _cd，交接来的 ES 形状带 _id。ES 8 的 notable 不存 event_id，只有 source_event_id
# （notable_update 认它，不认 _cd），所以它要排在 _cd 前面。
ID_CANDIDATES = ("_id", "alert_id", "event_id", "source_event_id", "_cd", "id")
TIME_CANDIDATES = ("_time", "@timestamp", "ts", "timestamp", "time")
MAX_ALERT_IDS = 200


def coerce_rank(v, default: int = 999) -> int:
    """Force an LLM-supplied priority_rank to int for sorting. The model may
    return a numeric string ("2"), a float, None, or garbage; any non-numeric
    value falls back to `default` so `sorted(key=...)` never mixes str<int."""
    if isinstance(v, bool):  # bool is an int subclass; treat as garbage
        return default
    if isinstance(v, int):
        return v
    try:
        return int(float(str(v).strip()))
    except (TypeError, ValueError):
        return default


def rating_fields(r: dict) -> dict:
    """The model's rating of one cluster, merged onto it. ``r`` is {} when the
    model left the cluster out: say so (rated False, rank / intent None) instead
    of passing a rank-999 / "unknown" placeholder off as a rating. Severity keeps
    info so severity-keyed consumers still get a valid level."""
    rated = bool(r)
    return {
        "rated": rated,
        "severity": r.get("severity") or "info",
        "priority_rank": coerce_rank(r.get("priority_rank")) if rated else None,
        "recommendation": r.get("recommendation") or "",
        "is_likely_fp": bool(r.get("is_likely_fp")),
        "fp_reason": r.get("fp_reason") or "",
        "attack_intent": (r.get("attack_intent") or "unknown") if rated else None,
    }


_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def rank_clusters(merged: list) -> list:
    """Sorted copy with a strict 1..N priority_rank. The prompt asks for unique
    ranks, but the model repeats them (R4: two #1, two #2 among 8 clusters).
    Ranked clusters order by the model's rank, then severity, then alert count
    (stable); a garbage rank (coerced to 999) sorts after the real ones. A
    cluster marked unrated (``rated`` False or rank None) keeps its rank and
    goes last."""
    unranked = [c for c in merged if c.get("rated") is False or c.get("priority_rank") is None]
    ranked = [c for c in merged if not (c.get("rated") is False or c.get("priority_rank") is None)]
    ranked.sort(key=lambda c: (coerce_rank(c.get("priority_rank")),
                               _SEV_ORDER.get(str(c.get("severity") or "").lower(), 5),
                               -int(c.get("count") or 0)))
    return [dict(c, priority_rank=i) for i, c in enumerate(ranked, 1)] + unranked


def _get(alert: dict, field: str):
    """Lookup supporting dotted paths (a.b.c) over nested dicts."""
    if field in alert:
        return alert[field]
    cur: Any = alert
    for part in field.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur if cur is not alert else None


def _risk_kind(v) -> str | None:
    """A (possibly multivalue) risk object type: any `user` -> user (the masking
    rule, copilot_masking._risk_type), all `system` -> system, None when empty."""
    kinds = {str(x).strip().lower() for x in (v if isinstance(v, list) else [v]) if str(x or "").strip()}
    if not kinds:
        return None
    if "user" in kinds:
        return "user"
    return "system" if kinds == {"system"} else next(iter(sorted(kinds)))


def risk_entity(alert: dict) -> tuple[str, Any] | None:
    """(entity_field, value) of an ES risk notable's risk object, else None."""
    for field, type_field in RISK_OBJECT_FIELDS:
        v, kind = alert.get(field), _risk_kind(alert.get(type_field))
        v = next((x for x in (v if isinstance(v, list) else [v]) if str(x or "").strip()), None)
        if v is None or kind is None:
            continue
        return RISK_OBJECT_KIND.get(kind, field), v
    return None


def _is_notable(alert: dict) -> bool:
    return (str(alert.get("index") or "").lower() == "notable"
            or any(f in alert for f, _t in RISK_OBJECT_FIELDS if f != "entity"))


def _first_present(alert: dict, candidates) -> str | None:
    for f in candidates:
        v = _get(alert, f)
        if v not in (None, "", []):
            return f
    return None


def _stringify(v) -> str:
    if v is None:
        return ""
    if isinstance(v, (str, int, float, bool)):
        return str(v)[:VALUE_CHAR_CAP]
    import json as _json
    try:
        return _json.dumps(v, ensure_ascii=False)[:VALUE_CHAR_CAP]
    except Exception:
        return str(v)[:VALUE_CHAR_CAP]


# Fields an analyst (and the model) need first. A `| fields *` row arrives in
# alphabetical order, so the cap used to fill with count / date_* / host /
# punct before `user` (rc5: no triage sample carried a user, and the model
# invented one). Splunk's own date_* / punct / … carry nothing a rating needs.
_SAMPLE_FIRST = ("user", "src_user", "dest_user", "user_name", "account", "account_name",
                 "src", "src_ip", "dest", "dest_ip", "risk_object", "risk_object_type", "risk_score",
                 "normalized_risk_object", "all_risk_objects", "entity", "entity_type",
                 "host", "signature", "rule_name", "search_name",
                 "severity", "mitre", "summary", "action", "command_line", "parent_process", "process")
_SAMPLE_NOISE = re.compile(r"^(?:date_\w+|punct|linecount|splunk_server(?:_group)?|timestartpos|timeendpos)$")
# Splunk's own classification of the event — useful, right after the key fields.
_SAMPLE_NEXT = re.compile(r"^(?:eventtype|tag(?:::\w+)?)$")


def _trim_sample(alert: dict) -> dict:
    first = [k for k in _SAMPLE_FIRST if k in alert]
    first += [k for k in alert if k not in first and _SAMPLE_NEXT.match(str(k))]
    rest = [k for k in alert if k not in first and not _SAMPLE_NOISE.match(str(k))]
    keep = (first + rest)[:SAMPLE_FIELD_CAP]
    # A kept risk object keeps its type (past the cap if need be): masking
    # decides user vs system from it, and fails closed (strict) without it.
    keep += [t for f, t in RISK_OBJECT_FIELDS + (("all_risk_objects", "risk_object_type"),)
             if f in keep and t in alert and t not in keep]
    out = {}
    for k in dict.fromkeys(keep):
        v = alert[k]
        out[k] = _stringify(v) if not isinstance(v, (dict, list)) else v
    return out


def _alert_id(alert: dict) -> str | None:
    f = _first_present(alert, ID_CANDIDATES)
    return _stringify(_get(alert, f)) if f else None


def _alert_ts(alert: dict) -> str | None:
    f = _first_present(alert, TIME_CANDIDATES)
    if not f:
        return None
    v = _get(alert, f)
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        from datetime import datetime, timezone
        try:
            return datetime.fromtimestamp(float(v), tz=timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return None
    return _stringify(v) or None


def mask_cluster_keys(c: dict, mode: str, result_spl=False) -> dict:
    """The cluster's signature / entity as the LLM may see them, masked by the
    FIELD they came from. Content masking alone sent a bare username entity
    (`entity_field: user`, `j.chen`) through in clear — rc6: the model then
    wrote `j.chen#1`. A user entity now gets the same placeholder as the
    samples' `user`. A group_by signature is `f=v | g=w` text: its pairs are
    masked by the text rules (user= / ip / email / secret pairs)."""
    from copilot_masking import mask_field_samples, mask_text

    def one(field, value):
        value = str(value)
        if not field or "," in field:
            return mask_text(value, mode)
        if result_spl is not False:  # a chat result column: mask by where it came from
            from copilot_masking import mask_spl_rows
            return mask_spl_rows(result_spl, [{field: value}], mode)[0][field]
        if field == "entity":
            field = "risk_object"  # an untyped / `other` ES risk object (risk_entity): strict
        return mask_field_samples(field, [value], mode)[0]
    return {"signature": one(c.get("signature_field"), c.get("signature", "")),
            "entity": one(c.get("entity_field"), c.get("entity", ""))}


LLM_SAMPLES_PER_CLUSTER = 2


def build_llm_input(clusters: list, mode: str, asset=None, result_spl=False) -> list:
    """THE triage payload for the LLM — every path (triage handler, auto-triage,
    MCP triage) and the leak probe build it here, so nothing assembles it by
    hand. Per cluster: id, signature / entity masked by field
    (mask_cluster_keys), count, and up to two samples with -enc payloads
    decoded then masked (mask_doc). Masking is reversible when the caller has
    a vault active (begin_vault); otherwise the lossy masks.
    ``asset(cluster) -> str | None`` adds trusted asset context (the handler's
    egress-gated copilot_enrich block); omitted elsewhere.
    ``result_spl``: the alerts are chat search-result rows (sent in clear by
    the preview) and this is their SPL, or None when it's unknown — columns are
    then masked by provenance (copilot_masking.mask_spl_rows; None fails
    closed). False (default): ordinary alerts, masked by field name."""
    from copilot_masking import MODE_AIRGAPPED, mask_doc, mask_spl_rows
    from copilot_psdecode import enrich_obj
    out = []
    for c in clusters:
        samples = [enrich_obj(s, mode != MODE_AIRGAPPED) for s in c["samples"][:LLM_SAMPLES_PER_CLUSTER]]
        entry = {
            "cluster_id": c["cluster_id"],
            **mask_cluster_keys(c, mode, result_spl),
            "count": c["count"],
            # Chat rows: by provenance, then the field-name pass every alert
            # gets (explain / investigate end with mask_text the same way).
            "samples": ([mask_doc(s, mode) for s in mask_spl_rows(result_spl, samples, mode)]
                        if result_spl is not False else [mask_doc(s, mode) for s in samples]),
        }
        block = asset(c) if asset else None
        if block:
            entry["asset"] = block
        out.append(entry)
    return out


def cluster_alerts(alerts: list, group_by: list | None = None) -> list:
    """Return clusters: [{cluster_id, signature_field, signature, entity_field,
    entity, count, samples, alert_ids, first_seen, last_seen}]. Each alert must
    be a dict; non-dicts are skipped.

    Grouping key:
      - explicit group_by fields if provided (joined values), else
      - auto-detected (signature-like field, entity-like field) per alert.
    Alerts that share the same key land in one cluster.
    """
    dict_alerts = [a for a in alerts if isinstance(a, dict)]
    buckets: dict[tuple, dict] = {}

    for alert in dict_alerts:
        if group_by:
            sig_field = ", ".join(group_by)
            parts = [f"{f}={_stringify(_get(alert, f))}" for f in group_by]
            sig_val = " | ".join(parts)
            ent_field = ""
            ent_val = ""
            key = ("gb", sig_val)
        else:
            sf = _first_present(alert, SIGNATURE_CANDIDATES)
            sig_field = sf or ""
            sig_val = _stringify(_get(alert, sf)) if sf else "(unknown signature)"
            risk = risk_entity(alert)
            if risk:
                ent_field, ent_val = risk[0], _stringify(risk[1])
            else:
                ef = _first_present(alert, _NOTABLE_ENTITY_CANDIDATES if _is_notable(alert)
                                    else ENTITY_CANDIDATES)
                ent_field = ef or ""
                ent_val = _stringify(_get(alert, ef)) if ef else ""
            key = (sig_val, ent_val)

        b = buckets.get(key)
        if b is None:
            b = {
                "signature_field": sig_field,
                "signature": sig_val,
                "entity_field": ent_field,
                "entity": ent_val,
                "count": 0,
                "samples": [],
                "alert_ids": [],
                "first_seen": None,
                "last_seen": None,
            }
            buckets[key] = b
        b["count"] += 1
        if len(b["samples"]) < MAX_SAMPLES_PER_CLUSTER:
            b["samples"].append(_trim_sample(alert))
        aid = _alert_id(alert)
        if aid and len(b["alert_ids"]) < MAX_ALERT_IDS:
            b["alert_ids"].append(aid)
        ts = _alert_ts(alert)
        if ts:
            # ISO 字符串按字典序比就是按时间比（同一来源同一格式）。
            b["first_seen"] = ts if b["first_seen"] is None or ts < b["first_seen"] else b["first_seen"]
            b["last_seen"] = ts if b["last_seen"] is None or ts > b["last_seen"] else b["last_seen"]

    clusters = []
    for i, b in enumerate(buckets.values(), 1):
        b["cluster_id"] = f"c{i}"
        clusters.append(b)
    return clusters


def demo():
    cs = cluster_alerts([
        {"_id": "a1", "rule_name": "ssh brute", "src_ip": "10.0.0.5", "_time": 1700000000},
        {"_id": "a2", "rule_name": "ssh brute", "src_ip": "10.0.0.5", "_time": 1700000100},
        {"event_id": "e3", "search_name": "port scan", "src": "10.0.0.9", "@timestamp": "2024-01-01T00:00:00Z"},
        "garbage",
    ])
    assert len(cs) == 2, cs
    a = next(c for c in cs if c["signature"] == "ssh brute")
    assert a["count"] == 2 and a["alert_ids"] == ["a1", "a2"], a
    assert a["first_seen"] < a["last_seen"] and a["first_seen"].startswith("2023-11-14"), a
    b = next(c for c in cs if c["signature"] == "port scan")
    assert b["alert_ids"] == ["e3"] and b["first_seen"] == b["last_seen"] == "2024-01-01T00:00:00Z"
    assert cluster_alerts([{"x": 1}])[0]["alert_ids"] == [] and cluster_alerts([{"x": 1}])[0]["first_seen"] is None
    print("copilot_triage self-check OK")


if __name__ == "__main__":
    demo()
