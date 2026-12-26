# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Time anchor for agentic investigations (2.0.17-rc4).

The agent wrote its run_spl windows relative to *now* (earliest=-24h), so an
investigation of an alert from last week searched the wrong day and found
nothing (rc3 on ent). The handler derives the alert's own time here, tells the
model to search an absolute window around it, and hands it to the tool
subprocess (env RST_COPILOT_TOOL_ANCHOR), whose run_spl refuses a now-relative
window with the absolute one to use instead (the prompt note alone didn't hold
in the rc6 final). Pure stdlib; no masking involved — a timestamp isn't a masked entity.
"""

import json
import re
from datetime import datetime, timedelta, timezone

ENV = "RST_COPILOT_TOOL_ANCHOR"
BEFORE = timedelta(hours=24)
AFTER = timedelta(hours=2)

# Alert-time fields, most specific first (Splunk / ES notables / generic JSON).
# On an ES notable `_time` is when the notable was created; orig_time /
# firstTime are when the underlying activity happened.
_TIME_KEYS = ("orig_time", "firstTime", "lastTime", "event_time", "trigger_time", "alert_time", "_time",
              "@timestamp", "timestamp", "time", "_indextime")
# Alert fields are attacker-influenced: a year far out (0001, 9999) would make
# the ±window arithmetic overflow. Same range the epoch path accepts.
_MIN_YEAR, _MAX_YEAR = 2001, 2096
# ISO-8601 parsed by hand: Splunk's Python 3.9 fromisoformat rejects "+0800"
# and fractions that aren't 3 or 6 digits.
_ZONE = r"\s*(Z|[+-]\d{2}(?::?\d{2})?|[A-Z]{2,5})?"
_ISO = re.compile(r"(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?)?" + _ZONE, re.I)
# Splunk's display / time-modifier forms, as `convert ctime(firstTime)` and
# ES notable views render them: 10/12/2026 09:09:37(.000) and 10/12/2026:09:09:37.
# Read as m/d/Y (Splunk's own order); only a first number > 12 is taken as d/m/Y.
_US = re.compile(r"(\d{1,2})/(\d{1,2})/(\d{4})[ :](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?" + _ZONE, re.I)
# Splunk renders _time with a zone NAME ("2026-10-12 09:09:37.000 GMT"); rc6
# alerts carried exactly that and got no anchor at all. GMT/UTC are UTC, and
# names that mean one offset map to it (the name also says whether DST is on).
# Ambiguous ones (CST = US Central or China, IST, BST, AST, …) and unknown
# words keep the wall clock naive; window() then widens by the worst-case
# offset so the true instant stays inside.
_UTC_NAMES = ("Z", "GMT", "UTC", "UT")
_ZONE_HOURS = {"EST": -5, "EDT": -4, "CDT": -5, "MST": -7, "MDT": -6, "PST": -8, "PDT": -7,
               "AKST": -9, "AKDT": -8, "HST": -10, "CET": 1, "CEST": 2, "EET": 2, "EEST": 3,
               "WET": 0, "WEST": 1, "MSK": 3, "JST": 9, "KST": 9, "HKT": 8, "SGT": 8,
               "AEST": 10, "AEDT": 11, "ACST": 9.5, "AWST": 8, "NZST": 12, "NZDT": 13}
# A naive anchor's zone is unknown relative to the search user's: offsets span
# UTC-12 .. UTC+14, so ±14h keeps the real instant inside the window.
NAIVE_SLACK = timedelta(hours=14)
_NESTED = ("raw", "_source", "result", "event")


def parse_time(v):
    """datetime for an epoch (s or ms; number or numeric string), an ISO-8601
    value, or Splunk's m/d/Y display forms, with an optional offset or zone
    name; None otherwise. Offsets are kept; a naive value stays naive."""
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, str):
        s = v.strip()
        if re.fullmatch(r"\d{9,13}(?:\.\d+)?", s):
            v = float(s)
        else:
            return _parse_iso(s)
    if isinstance(v, (int, float)):
        if v > 1e12:
            v /= 1000.0
        if 1e9 <= v < 4e9:
            return datetime.fromtimestamp(v, tz=timezone.utc)
    return None


def _parse_iso(s):
    m = _ISO.fullmatch(s)
    if m:
        y, mo, d, h, mi, sec, frac, tz = m.groups()
    else:
        m = _US.fullmatch(s)
        if not m:
            return None
        mo, d, y, h, mi, sec, frac, tz = m.groups()
    if not _MIN_YEAR <= int(y) <= _MAX_YEAR:
        return None
    if m.re is _US and int(mo) > 12 >= int(d):
        mo, d = d, mo  # Splunk shows m/d/Y; 13/05/2026 can only be d/m/Y
    try:
        t = datetime(int(y), int(mo), int(d), int(h or 0), int(mi or 0), int(sec or 0),
                     int((frac or "0")[:6].ljust(6, "0")))
        if tz:
            name = tz.upper()
            if name in _UTC_NAMES:
                return t.replace(tzinfo=timezone.utc)
            if name in _ZONE_HOURS:
                return t.replace(tzinfo=timezone(timedelta(hours=_ZONE_HOURS[name])))
            if tz[0] not in "+-":
                return t  # ambiguous / unknown name: naive, see NAIVE_SLACK
            hhmm = tz[1:].replace(":", "").ljust(4, "0")
            off = timedelta(hours=int(hhmm[:2]), minutes=int(hhmm[2:]))
            return t.replace(tzinfo=timezone(off if tz[0] == "+" else -off))
    except ValueError:  # 2026-02-30, +25:00, …
        return None
    return t


def _doc_time(doc):
    if not isinstance(doc, dict):
        return None
    for k in _TIME_KEYS:
        t = parse_time(doc.get(k))
        if t:
            return t
    for k in _NESTED:
        t = _doc_time(doc.get(k))
        if t:
            return t
    return None


# A timestamp inside free text (log lines, row values), in any form parse_time
# reads; a date alone doesn't count. Zone names only when spelled as GMT / UTC /
# UT here, so "09:09:37 PowerShell" doesn't swallow a word as a zone.
_IN_TEXT = re.compile(
    r"(?<![\d/.-])(?:\d{4}-\d{2}-\d{2}[T ]|\d{1,2}/\d{1,2}/\d{4}[ :])\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?"
    r"(?:\s*(?:Z|[+-]\d{2}(?::?\d{2})?|GMT|UTC|UT)(?![A-Za-z]))?")


def find_times(text):
    """Every timestamp parse_time understands inside ``text``, in order."""
    return [t for m in _IN_TEXT.finditer(text or "") if (t := parse_time(m.group(0)))]


def has_stamp(text):
    """Something shaped like a dated timestamp is in ``text`` (whether or not
    it parses: a year out of range or an impossible date still names a date)."""
    return bool(_IN_TEXT.search(text or ""))


def find_anchor(alert, context=None):
    """The alert's time; else the latest event time in the caller's context
    (a JSON array of events); else None (callers then keep now-relative)."""
    return _usable(_find(alert, context))


def _find(alert, context):
    try:
        t = _doc_time(json.loads(alert)) if alert else None
    except (TypeError, ValueError):
        t = None
    if t or not context:
        return t
    try:
        events = json.loads(context)
    except (TypeError, ValueError):
        return None
    times = [t for e in events if (t := _doc_time(e))] if isinstance(events, list) else []
    try:
        return max(times) if times else None
    except TypeError:  # naive and aware mixed: take the last one listed
        return times[-1]


def _usable(t):
    """Belt and braces on top of the parse-time year bound: an anchor whose
    window can't be computed is no anchor (never an OverflowError mid-request)."""
    if t is None:
        return None
    try:
        window(t)
    except OverflowError:
        return None
    return t


def iso(t):
    return t.replace(microsecond=0).isoformat()


def bound(t):
    """``t`` as an earliest=/latest= value Splunk reads: epoch when the zone is
    known, else %m/%d/%Y:%H:%M:%S (the searching user's zone). Never ISO: Splunk
    rejects it (10.4.1; older paths matched nothing), and a model shown ISO
    writes ISO back."""
    t = t.replace(microsecond=0)
    return str(int(t.timestamp())) if t.tzinfo else t.strftime("%m/%d/%Y:%H:%M:%S")


def window(t):
    """(earliest, latest) around anchor ``t``: -24h / +2h, plus NAIVE_SLACK on
    both sides when t carries no zone (its true offset to the searcher is unknown)."""
    slack = _slack(t)
    return t - BEFORE - slack, t + AFTER + slack


def _slack(t):
    return NAIVE_SLACK if t.tzinfo is None else timedelta(0)


def _hours(d):
    return round(d.total_seconds() / 3600)


def _span(t):
    """(zh, en) wording of window(t) relative to the alert."""
    zh = f"告警前 {_hours(BEFORE)} 小时到告警后 {_hours(AFTER)} 小时"
    en = f"{_hours(BEFORE)} h before to {_hours(AFTER)} h after the alert"
    if _slack(t):
        zh += f"，告警时区未知，两头各多留 {_hours(NAIVE_SLACK)} 小时"
        en += f", plus {_hours(NAIVE_SLACK)} h on each side because the alert's time zone is unknown"
    return zh, en


def prompt_note(t):
    """System-prompt lines that pin run_spl windows to the alert time. The alert
    time is also given as the bound value itself: shown only a window, a model
    took latest (alert + 2h) for the alert time and searched forward from it (rc13)."""
    start, end = window(t)
    return f"""

时间锚点：告警时间是 {iso(t)}，写成 earliest/latest 的值就是 {bound(t)}。用 run_spl 取证时以它为准、写**绝对时间窗**，例如 earliest={bound(start)} latest={bound(end)}（即 {iso(start)} 至 {iso(end)}：{_span(t)[0]}；latest 是窗口终点、不是告警时间；可按需收窄或放宽）；只查告警之后的事件写 earliest={bound(t - _slack(t))} latest={bound(end)}。earliest/latest 只写 epoch 秒或 %m/%d/%Y:%H:%M:%S（必须带时刻和四位年份，不要只写日期），一段搜索里 earliest/latest 各只写一次（Splunk 一次搜索只用一个时间范围，重复写或分在 OR 两边都会静默查错），不要写 ISO 时间：Splunk 不认，会报错或一条也查不到；给分析员的 SPL 也一样。不要写 earliest=-24h 这类相对“现在”的时间窗：告警可能发生在很久以前，相对窗口会查不到。"""


def followup_note(t, now=None):
    """Time lines for a follow-up question (op=followup). The analyst asks it
    now, so "the last 7 days" counts back from now, not from the alert: the
    alert time is given for questions about the alert itself, and run_spl is
    not pinned to it (no now-relative refusal on this path)."""
    now = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    alert = f"原告警时间是 {iso(t)}（earliest/latest 的值写 {bound(t)}）；问到告警本身或告警前后时以它为准。" if t else ""
    return f"""

时间：现在是 {iso(now)}（earliest/latest 的值写 {bound(now)}）。{alert}追问里的「最近 N 天 / 小时」从现在往前算，例如最近 7 天写 earliest={bound(now - timedelta(days=7))} latest={bound(now)}。earliest/latest 只写 epoch 秒或 %m/%d/%Y:%H:%M:%S（带时刻和四位年份），一段搜索里各只写一次，不要写 ISO 时间：Splunk 不认，会报错或一条也查不到；给分析员的 SPL 也一样。"""


# Time bounds tied to now. Any one of them refuses the search, wherever it sits
# (outer search or subsearch): an absolute bound elsewhere doesn't excuse it.
# earliest / latest / _index_* with a relative value (latest=now alone is fine);
# legacy startdaysago= & co.; and any now() / time() call, which in an
# investigation can only measure from the wrong moment.
_REL_BOUND = re.compile(
    r"(?<![\w.])((?:_index_)?(?:earliest|latest))\s*=\s*\"?([-+@]|now\b|rt)", re.I)
_LEGACY_AGO = re.compile(r"(?<![\w.])(?:start|end)?(?:days|hours|minutes|seconds)ago\s*=", re.I)
_NOW_CALL = re.compile(r"(?<![\w.])(?:now|time)\s*\(\s*\)", re.I)


def _quoted(spl, pos):
    """True when ``pos`` sits inside a "…" string literal."""
    inside = esc = False
    for ch in spl[:pos]:
        if esc:
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == '"':
            inside = not inside
    return inside


def _now_relative(spl):
    for m in _REL_BOUND.finditer(spl):
        if _quoted(spl, m.start()):
            continue
        key, val = m.group(1).lower(), m.group(2).lower()
        if key.endswith("latest") and val == "now":
            continue  # "up to now" after an absolute start is still anchored
        return True
    return any(not _quoted(spl, m.start()) for rx in (_LEGACY_AGO, _NOW_CALL) for m in rx.finditer(spl))


def now_relative_refusal(spl, anchor_iso):
    """Error text when the alert time is known but the search's window is tied
    to now instead (a relative earliest=/latest=/_index_* bound, startdaysago=
    & co., or now()/time() anywhere outside a string literal): an older
    alert's investigation would search the wrong hours. '' when it doesn't
    apply — no anchor, absolute bounds only (latest=now allowed), or no bound
    at all (all-time). Model-facing, so plain ASCII English like the other
    tool messages; the window it suggests passes this guard as written."""
    if not anchor_iso or not _now_relative(spl or ""):
        return ""
    t = parse_time(anchor_iso)
    if not t:
        return ""  # fail open on our own bad anchor: never block searches on it
    start, end = window(t)
    return (f"refused: the alert happened at {iso(t)} (as a bound value: {bound(t)}); search a window around "
            f"it, not relative to now. Use earliest={bound(start)} latest={bound(end)} ({iso(start)} to {iso(end)}: "
            f"{_span(t)[1]}; latest is the window end, not the alert time; narrow or widen "
            "as needed): epoch or %m/%d/%Y:%H:%M:%S values (always with the time and a four-digit year), each "
            "bound once per search (Splunk applies one time range per search), never ISO, "
            "with no relative earliest/latest, "
            "no *ago= options and no now() or time().")
