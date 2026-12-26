# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Post-hoc evidence check for investigation conclusions (2.0.17).

The model can state facts its evidence doesn't support (run R3: a C2 beacon
"started ~47 min after the login, from deploy" while the rows show it started
earlier from j.chen's WS-FIN-07). After the answer is produced, every concrete
claim in the timeline / affected assets / kill-chain + MITRE evidence lines is
looked up in what the model was actually given — the alert, caller context,
asset background and what every tool returned — and items whose entities or
timestamps don't appear there are marked unverified.

Deterministic: no LLM call, no search. Compare in ONE value space: the caller
passes the conclusion after vault.unmask_obj and the evidence unmasked in
memory (never persisted) — the alert/context it passes are the real originals.
Only item indexes + the unmatched claim strings (taken from the conclusion
itself) are returned.

Every tool's output is in the corpus: run_spl rows and the (capped) JSON the
other tools returned (get_fields samples, lookup_asset, search_kb, …), all kept
in the trace as `evidence` by bin/tools.py.
"""

import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone

from copilot_time_anchor import find_times, has_stamp

TIME_TOLERANCE = timedelta(minutes=2)
_MAX_VALUES = 5
# The identifier patterns are linear per start position, so a long run of
# dotted / hyphenated text costs O(n^2) (~0.4 s at 10k chars). A claim is a
# sentence; only its head is scanned.
_MAX_CLAIM = 1000

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# An embedded IPv4 tail (::ffff:10.1.2.3) is part of the address; a sentence's
# final '.' is not.
_IPV6 = re.compile(r"(?<![0-9A-Fa-f:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}"
                   r"(?::(?:\d{1,3}\.){3}\d{1,3})?(?![0-9A-Fa-f:]|\.\d)")
# A URL ends at whitespace, quotes, brackets and any full-width punctuation
# (ld.ps1（DownloadString… was read as one value on ent rc1).
_URL = re.compile(r"https?://[^\s\"'<>()\[\]　-〿！-／：-＠［-｀｛-･]+", re.I)
# re.ASCII: with Unicode \b a CJK character counts as a word character, so
# 用户jchen@corp.com登录 / 哈希<sha256>出现 had no boundary and went unchecked.
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", re.ASCII)
# DOMAIN\user only as a whole token, never a piece of a path: C:\Users\j.chen\AppData
# gave Users\j.chen (and, with a mask in it, n\AppData) on ent rc1.
_DOMAIN_USER = re.compile(r"(?<![\\:*\w.$-])[A-Za-z0-9.-]+\\[A-Za-z0-9._$-]+(?![\\\w$-])", re.ASCII)
_HASH = re.compile(r"\b(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})\b", re.ASCII)
# host.domain.tld, j.chen, cmd.exe — ASCII only so CJK around it doesn't glue on.
_DOTTED = re.compile(r"(?<![A-Za-z0-9_.-])[A-Za-z0-9][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*\.[A-Za-z][A-Za-z0-9_-]+(?![A-Za-z0-9_-])")
# WS-FIN-07, svc_backup, web-03 — needs a digit or underscore, so English
# hyphenated words (brute-force, follow-up) aren't taken for identifiers.
_IDENT = re.compile(r"(?<![A-Za-z0-9_.-])[A-Za-z][A-Za-z0-9]*(?:[-_][A-Za-z0-9]+)+(?![A-Za-z0-9_-])")
_MITRE = re.compile(r"^T[A]?\d{4}(?:\.\d{3})?$", re.I)
# Masking shapes left after unmask (a placeholder this run never minted).
# Every masking shape (cloud /24, private /16, IPv6 /64 or /48, a***z / ab***z,
# a 2-char user a*, emails); ASCII \b so a shape glued to CJK still counts.
_SHAPE = re.compile(r"(?:\d{1,3}\.){3}x\b|\d{1,3}\.\d{1,3}\.x\.x\b"
                    r"|[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,3}::x\b"
                    r"|[^\s\"'，。、；（）()\\/:]*\*{3}[^\s\"'，。、；（）()\\/:]*"  # a path segment, not the path
                    r"|(?<![\w*])[A-Za-z0-9]\*(?:@[A-Za-z0-9.-]+)?(?![\w*])", re.ASCII)

# Epoch seconds, or milliseconds (13 digits) as some sources write _time.
_EPOCH = re.compile(r"(?<![\d.])(1[5-9]\d{8})(?:\d{3})?(?:\.\d+)?(?![\d.])")
_CLOCK = re.compile(r"(?<![\d:])(\d{1,2}):(\d{2})(?::(\d{2}))?(?![\d:])")

# Identifiers the model can only copy, never work out: a notable / alert /
# incident / case / record id, a search sid, a ticket number (rc8 en: "Update
# Splunk notable event 33598892", a number in no row or alert). A bare number
# is a count or a size, so only a labelled one is taken, and the value alone is
# looked up. The value is 3+ digits or a token with a digit in it, so "alert 2"
# or "case one" isn't a claim. Without a marker (id / number / no. / # / : / =)
# the value must look like an id, 5+ digits or letters and digits: "in case
# 2026 we see" and "the job 100 times" are prose. notable / incident / ticket /
# record are rarely prose, so a bare one takes any id value ("ticket 9981").
# A hex id or UUID may start with a digit (7a1b2c3d-4e5f-…). A value followed by
# a unit after a bare label is a count ("record 500 bytes", "告警 12345 次";
# with a marker it stays an id: "ticket #9981 times out"), and "a notable 1500"
# / "a record 12000" are adjectives and nouns, not labels.
# ponytail: known limits, each only a spurious or missed "unverified" mark:
# the unit list is open-ended ("notable 1500 requests / ms" is still read as an
# id); "the notable 1500" is read as an id; a bare "notable 4711 events" is
# taken as a count; a T-number ticket ("ticket T1234") is dropped as a MITRE id.
_HEX_ID = r"(?=[\d-]*[a-f])\d[0-9a-f-]{5,}"
_NOT_COUNT = (r"(?!\s*(?:%|(?:bytes?|[kmg]b|times?|attempts?|logins?|events?|hits?|rows?)\b"
              r"|[条次个笔起件行]))")
_ID_VALUE = r"#?\s*(" + _HEX_ID + r"|\d{3,}|[A-Za-z][\w-]*\d[\w-]*)(?![\w.:-]*\w)"
_ID_SHAPED = r"(" + _HEX_ID + r"|\d{5,}|[A-Za-z][\w-]*\d[\w-]*)(?![\w.:-]*\w)" + _NOT_COUNT
_ID_LABEL = r"\b(?:notable(?:\s+event)?|alert|incident|case|ticket|record|job)"
_INSTANCE_ID = re.compile(
    r"(?:" + _ID_LABEL + r"[\s_]*(?:id|number|no\.?)|\bsid|\bsearch\s+id)\s*[:=]?\s*" + _ID_VALUE
    + r"|" + _ID_LABEL + r"\s*(?:[:=]|(?=#))\s*" + _ID_VALUE
    # "a notable 1500" / "a record 12000": consumed with no value, so the
    # label isn't read. Only the words that can be an adjective or a noun.
    # (?!event…): when "notable event" backtracks to "notable", a marker after
    # "event" (a notable event ID 33598892) must still be read.
    + r"|\ban?\s+(?:notable(?:\s+event)?|record)\s+(?!event|(?:id|number|no)\b)(?=\w)"
    + r"|\b(?:notable(?:\s+event)?|incident|ticket|record)\s+" + _ID_VALUE + _NOT_COUNT
    + r"|\b(?:case|job|alert)\s+" + _ID_SHAPED
    + r"|(?:工单|告警|事件|记录)\s*(?:编号|ID|号)\s*[:：=]?\s*" + _ID_VALUE
    + r"|(?:工单|告警|事件|记录)\s*" + _ID_SHAPED, re.I | re.ASCII)
# ServiceNow numbers (INC0012345), whatever label the model puts on them.
_TICKET = re.compile(r"\b(?:INC|CHG|RITM|REQ|PRB|TASK|SIR)\d{5,}\b", re.ASCII)
# A Windows event code / Sysmon event id named as having happened (EventCode
# 4688, Event ID 4624). Checked in the fact sections only: a recommendation to
# hunt for 4625 names a code that isn't in the rows yet.
_EVENT_CODE = re.compile(r"\b(?:event[\s_]*(?:code|id)|事件\s*(?:代码|ID))\s*[:=：]?\s*(\d{1,5})(?!\d)",
                         re.I | re.ASCII)
# A detection named in quotes after rule / saved search / correlation search.
# Unquoted names can't be told from prose, so they aren't checked.
_RULE_NAME = re.compile(r"\b(?:rule|saved\s+search|correlation\s+search|detection|规则)\s*(?:name)?\s*[:=：]?\s*"
                        r"[\"“「']([^\"”」'\n]{4,120})[\"”」']", re.I)
# Negated SPL terms: `NOT notable_id=1`, `NOT id = 1`, `NOT (… 1 …)`,
# `NOT [search …]`, `NOT match(id,"1")`, `NOT x IN (1)`, `x NOT IN (1, 2)`,
# `notable_id!=1`. A search that excludes an id doesn't back it. Quoted strings
# are copied as they are ("this is NOT 4711" is a value, not a negation).
_NEG = re.compile(r'"|!=|\bNOT\b')
_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"?')
_WS = re.compile(r"\s*")
_NOT_HEAD = re.compile(r"\s*(?:IN\b\s*)?")
_NOT_TERM = re.compile(r'(?:[^\s()\[\]|"=<>!]|"(?:[^"\\]|\\.)*")+')
_NOT_OP = re.compile(r"\s*(?:[=<>!]=?|IN\b)\s*")
_BARE = re.compile(r'[^\s()\[\]|"]+')
_GROUP_TOK = re.compile(r'"(?:[^"\\]|\\.)*"?|[()\[\]]')


def _group(spl, j):
    """End of the balanced (…) / […] group that starts at ``j``."""
    depth = 0
    for t in _GROUP_TOK.finditer(spl, j):
        c = t.group()
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
            if not depth:
                return t.end()
    return len(spl)


def _value(spl, j):
    """End of the value at ``j``: a group, a quoted string or a bare token."""
    if spl.startswith(("(", "["), j):
        return _group(spl, j)
    m = _QUOTED.match(spl, j) or _BARE.match(spl, j)
    return m.end() if m else j


def _drop_negated(spl):
    """``spl`` without its negated terms (NOT is case-sensitive in SPL)."""
    out, i = [], 0
    while m := _NEG.search(spl, i):
        if m.group() == '"':
            j = _QUOTED.match(spl, m.start()).end()
            out.append(spl[i:j])
            i = j
            continue
        out.append(spl[i:m.start()])
        if m.group() == "!=":
            j = _value(spl, _WS.match(spl, m.end()).end())
        else:
            j = _NOT_HEAD.match(spl, m.end()).end()
            if spl.startswith(("(", "["), j):
                j = _group(spl, j)
            elif t := _NOT_TERM.match(spl, j):
                j = t.end()
                if spl.startswith("(", j):        # match(id,"1"), like(…)
                    j = _group(spl, j)
                elif op := _NOT_OP.match(spl, j):
                    j = _value(spl, op.end())
        out.append(" ")
        i = j
    out.append(spl[i:])
    return "".join(out)


def _walk(obj, out):
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.append(str(k))
            _walk(v, out)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _walk(v, out)
    elif obj is not None:
        out.append(str(obj))


def _texts(source):
    """A JSON string is walked (keys + values, no escaping); other text as-is."""
    out = []
    if isinstance(source, str):
        try:
            _walk(json.loads(source), out)
        except (TypeError, ValueError):
            out.append(source)
    else:
        _walk(source, out)
    return out


def _ip(s):
    try:
        return str(ipaddress.ip_address(s.strip("[]")))
    except ValueError:
        return None


# ASCII identifier characters: a value only counts as present when it isn't
# part of a longer one (web-1 inside web-10, 10.1.2.3 inside 10.1.2.30).
# Dots stay a boundary (host inside host.corp.com); CJK around a value too.
_WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")


def _contains(text, v):
    i = text.find(v)
    while i != -1:
        j = i + len(v)
        if (i == 0 or text[i - 1] not in _WORD) and (j == len(text) or text[j] not in _WORD):
            return True
        i = text.find(v, i + 1)
    return False


class Corpus:
    """Everything the model was given, normalised for lookup."""

    def __init__(self, sources, searched=()):
        # The SPL of searches that returned rows: backs a labelled identifier
        # only (EventCode=4624 | stats count by user returns no EventCode
        # column, yet every row is a 4624). Never IPs / users / hosts — a
        # searched value isn't evidence the value was found.
        # ponytail: an OR'd search (EventCode=4624 OR EventCode=4625) backs
        # both codes when only one matched; per-clause hits would need the rows.
        self.searched = "\n".join(_drop_negated(s) for s in searched if isinstance(s, str)).lower()
        texts = []
        for s in sources:
            if s:
                texts.extend(_texts(s))
        raw = "\n".join(texts)
        self.text = raw.lower()
        self.ips = {ip for t in (_IPV4.findall(raw) + _IPV6.findall(raw)) if (ip := _ip(t))}
        # One time parser for the app (copilot_time_anchor): ISO with an offset or a
        # zone name ("… GMT", as Splunk renders _time) and m/d/Y display forms;
        # epochs (s / ms) as before.
        self.times = find_times(raw)
        self.times += [datetime.fromtimestamp(int(e), tz=timezone.utc) for e in _EPOCH.findall(raw)]

    def has(self, value):
        v = value.strip().lower()
        if not v:
            return True
        ip = _ip(v)
        if ip:
            return ip in self.ips or _contains(self.text, v)
        return _contains(self.text, v)

    def has_id(self, value):
        return self.has(value) or _contains(self.searched, value.strip().lower())


    def has_time(self, raw):
        """True/False when ``raw`` parses as a time, None when it doesn't."""
        stamped = find_times(raw or "")
        if not stamped and has_stamp(raw):
            # A dated claim we can't read (year out of range, 2026-13-45): its
            # date can't be backed, so don't fall back to matching the clock.
            return False
        if stamped:
            claim = stamped[0]
            for c in self.times:
                if claim.tzinfo and c.tzinfo and abs(claim - c) <= TIME_TOLERANCE:
                    return True
                # Wall clock as written — the model often drops or swaps the zone.
                if abs(claim.replace(tzinfo=None) - c.replace(tzinfo=None)) <= TIME_TOLERANCE:
                    return True
                if claim.tzinfo is None and c.tzinfo and abs(claim - c.astimezone(timezone.utc).replace(tzinfo=None)) <= TIME_TOLERANCE:
                    return True
                # A zoned claim against a zone-less source time read as UTC.
                if claim.tzinfo and c.tzinfo is None and abs(claim.astimezone(timezone.utc).replace(tzinfo=None) - c) <= TIME_TOLERANCE:
                    return True
            return False
        m = _CLOCK.search(raw or "")
        if not m:
            return None
        hh, mm, ss = int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)
        if hh > 23 or mm > 59 or ss > 59:
            return None
        claim = hh * 3600 + mm * 60 + ss
        tol = TIME_TOLERANCE.total_seconds()
        for c in self.times:
            for w in (c, c.astimezone(timezone.utc)) if c.tzinfo else (c,):
                d = abs(claim - (w.hour * 3600 + w.minute * 60 + w.second))
                if min(d, 86400 - d) <= tol:
                    return True
        return False


def _dedup(found):
    seen, out = set(), []
    for s in found:
        if s.lower() not in seen:
            seen.add(s.lower())
            out.append(s)
    return out


def _labelled(text, rxs):
    """The captured value of each labelled-identifier match."""
    out = []
    for rx in rxs:
        for m in rx.finditer(text):
            v = next((g for g in m.groups() if g), None) if m.groups() else m.group(0)
            if v and v.strip() and not _MITRE.match(v.strip()):  # 告警 T1059 names a technique
                out.append(v.strip())
    return out


def _labelled_ids(text):
    """Lower-cased values of every labelled identifier in ``text`` (the ones a
    search's SPL may back)."""
    if not isinstance(text, str):
        return set()
    return {v.lower() for v in _labelled(text[:_MAX_CLAIM], (_INSTANCE_ID, _TICKET, _EVENT_CODE, _RULE_NAME))}


def identifiers(text):
    """Instance identifiers only (notable / alert / record ids, sids, tickets):
    what a recommendation or summary may name, and only the evidence can supply."""
    if not isinstance(text, str) or not text:
        return []
    return _dedup(_labelled(text[:_MAX_CLAIM], (_INSTANCE_ID, _TICKET)))


def entities(text):
    """Concrete, checkable values named in free text (deduped, in order)."""
    if not isinstance(text, str) or not text:
        return []
    text = text[:_MAX_CLAIM]
    found = _labelled(text, (_INSTANCE_ID, _TICKET, _EVENT_CODE, _RULE_NAME))
    spans = []

    def take(rx, keep=lambda s: True):
        for m in rx.finditer(text):
            if any(a <= m.start() < b for a, b in spans):
                continue  # already inside a longer match (URL > domain > ident)
            s = m.group(0).rstrip(".,;:!?")
            if s and keep(s):
                spans.append((m.start(), m.end()))
                found.append(s)

    take(_URL)
    take(_EMAIL)
    take(_DOMAIN_USER)
    take(_SHAPE)
    take(_IPV4, lambda s: _ip(s) is not None)
    take(_IPV6, lambda s: _ip(s) is not None and s.count(":") >= 2)
    take(_HASH)
    take(_DOTTED, lambda s: not _MITRE.match(s) and not _ip(s))
    take(_IDENT, lambda s: not _MITRE.match(s) and any(ch.isdigit() or ch == "_" for ch in s))
    return _dedup(found)


def _list(v):
    """A malformed section (`timeline: 5`, a string, a dict) has no items to
    check — iterating it would check characters or raise."""
    return v if isinstance(v, list) else []


def _missing(corpus, values, ids=frozenset()):
    return [v for v in values if not (corpus.has_id(v) if v.lower() in ids else corpus.has(v))]


def check(result, sources, searched=()):
    """Annotate nothing; return {version, checked, unverified, items:[{section,
    index, values}]} for ``result`` against ``sources`` (alert / context /
    asset text / evidence rows, all in the same value space as ``result``).
    ``searched``: the SPL of the searches that returned rows (evidence_searches)."""
    corpus = Corpus(sources, searched)
    items, checked = [], 0

    def add(section, idx, missing, had_claim):
        nonlocal checked
        if not had_claim:
            return
        checked += 1
        if missing:
            items.append({"section": section, "index": idx, "values": missing[:_MAX_VALUES]})

    for i, ev in enumerate(_list(result.get("timeline"))):
        if not isinstance(ev, dict):
            continue
        t = str(ev.get("time") or "")
        ok_time = corpus.has_time(t)
        text = str(ev.get("event") or "")
        ents = entities(text)
        missing = ([t] if ok_time is False else []) + _missing(corpus, ents, _labelled_ids(text))
        add("timeline", i, missing, ok_time is not None or bool(ents))

    for i, a in enumerate(_list(result.get("affected_assets"))):
        if not isinstance(a, dict) or not str(a.get("id") or "").strip():
            continue
        aid = str(a["id"]).strip()
        ok = corpus.has(aid) or ((ents := entities(aid)) and not _missing(corpus, ents))
        add("affected_assets", i, [] if ok else [aid], True)

    for section in ("attack_chain", "mitre_techniques"):
        for i, s in enumerate(_list(result.get(section))):
            if not isinstance(s, dict):
                continue
            text = str(s.get("evidence") or "")
            ents = entities(text)
            add(section, i, _missing(corpus, ents, _labelled_ids(text)), bool(ents))

    # Free text the model writes around the facts: only the identifiers in it
    # are checked (a hunting SPL in a recommendation names fields and hosts
    # that aren't in the rows on purpose).
    for i, a in enumerate(_list(result.get("recommended_actions"))):
        ids = identifiers(a if isinstance(a, str) else "")
        add("recommended_actions", i, _missing(corpus, ids, {v.lower() for v in ids}), bool(ids))
    for section in ("summary", "false_positive_reason"):
        ids = identifiers(result.get(section) if isinstance(result.get(section), str) else "")
        add(section, 0, _missing(corpus, ids, {v.lower() for v in ids}), bool(ids))

    return {"version": 1, "checked": checked, "unverified": len(items), "items": items}


def evidence_rows(calls):
    """What the tools handed the model this turn (still tokenised): run_spl's
    rows and the other tools' returned JSON."""
    return [c["evidence"] for c in calls or []
            if isinstance(c, dict) and c.get("ok") and c.get("evidence")]


def evidence_searches(calls):
    """The SPL (still tokenised) of each run_spl that returned rows."""
    return [c["spl"] for c in calls or []
            if isinstance(c, dict) and c.get("tool") == "run_spl" and c.get("ok")
            and isinstance(c.get("spl"), str) and (c.get("row_count") or 0) > 0]
