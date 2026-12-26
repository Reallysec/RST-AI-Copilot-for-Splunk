# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Syntax check for the SPL in advice (2.0.17).

Triage recommendations and investigation recommended_actions carry SPL the
analyst copies, and the model sometimes writes SPL that doesn't run
(`| lookup asset_list ip as src_ip where category=scanner`). Each snippet
(copilot_toolguard.advice_spl) goes to the local splunkd's own parser on the
text the analyst sees (after unmask), never to the LLM. A rejected snippet is
stored with the parser's message next to its advice item, so the archived
record shows the same mark.

The parser is asked in the Search app (/servicesNS/<analyst>/search), where
the UI's "open in Search" link runs the SPL. parse_only=f also resolves lookups
and time terms (ent 10.4.1: parse_only=t accepts a lookup that doesn't exist
and a date-only earliest=10/12/2026) — but it evaluates subsearches (measured
on ent 10.4.1: `search index=_internal [ search index=_internal <tag> | head 1
| fields host ] | head 1` dispatched a job for the bracketed part and left an
_audit entry; parse_only=t did not), and macro / saved-search expansion was
not provable either way. So parse_only=f is used only for a snippet with no
backtick, no `[`, and every command (the first and each after a `|`) in
_FULL_PARSE_CMDS, a read-only set that takes no subsearch and names no saved
object to expand. Anything else gets parse_only=t: syntax only, less caught.
Lookups stay in the set: full-parsing `| makeresults | eval clienthost="…" |
lookup dnslookup clienthost OUTPUT clientip` (ent 10.4.1, Search ns) returned
200 with no new job or dispatch dir and nothing in _internal, while a oneshot
of the same SPL ran the lookup (2 dispatch dirs, clientip returned).

Cosmetic: capped, short timeouts, and any failure to ask (timeout, 401, 403,
404, 5xx, odd body) marks nothing and stops checking — it never fails or holds
up the analysis. Only a 400 with an error message is a verdict on the SPL.

Index names (rc14): models invent indexes (`index=dns`, `index=windows`) or
name one that is empty here (`index=main` with 0 events). Each snippet's
`index=x` / `index IN (…)` names, minus wildcards and _internal-style ones, are
compared with the analyst's index list (data/indexes, fetched once per result)
and marked kind "index_missing" / "index_empty" next to the syntax marks (kind
"syntax", or no kind in records archived before rc14). A search head's
data/indexes lists only its own indexes, so with distributed peers there is no
verdict and nothing is marked; any failure to ask marks nothing, as above.
"""

import json
import logging
import re
import time
from urllib.parse import quote

from copilot_toolguard import advice_spl

logger = logging.getLogger(__name__)

SEARCH_APP = "search"
MAX_SNIPPETS = 20
PARSE_TIMEOUT = 3  # seconds per parse
BUDGET = 6  # seconds per result
MIN_CALL = 0.5  # seconds: less left in the budget, no new call
PROSE_TAIL = 8  # trailing plain words a prose snippet may have swallowed
_PLAIN_WORD = re.compile(r"^[(A-Za-z][A-Za-z,.'()/-]*$")
# Read-only, no subsearch argument (append / appendcols / join / union / map are
# out), no saved object to expand (savedsearch / from / loadjob / datamodel /
# pivot are out), no side effect (outputlookup / collect / sendalert … are out).
_FULL_PARSE_CMDS = frozenset({
    "search", "where", "stats", "eventstats", "streamstats", "timechart", "chart", "top", "rare",
    "eval", "table", "fields", "rename", "rex", "regex", "sort", "head", "tail", "dedup", "reverse",
    "bin", "bucket", "fillnull", "lookup", "inputlookup", "makeresults", "tstats", "metadata",
    "eventcount", "spath", "mvexpand", "makemv", "transaction", "convert", "addinfo",
})
# A command name that ends at whitespace, | or the end: `| stats-evil` is not stats.
_CMD = re.compile(r"(?:^|\|)\s*([A-Za-z][A-Za-z0-9_]*)(?=\s|\||$)")
# tstats … from datamodel=X expands a data model, like the excluded datamodel command
_DATAMODEL = re.compile(r"\bdatamodel\s*[=:]", re.I)
# index=x / index="x" / index IN (x, y); not _index_earliest=, sourceindex=, index!=
# A quoted name needs its closing quote; an unquoted one ends at a delimiter
# (index=a.b / index=lower(x) are not index names).
_NAME = r"(?:\"([^\"]*)\"|([A-Za-z0-9_*-]+)(?![\w.:(\"]))"
_INDEX_EQ = re.compile(r"(?<![\w.])index\s*=\s*" + _NAME, re.I)
_INDEX_IN = re.compile(r"(?<![\w.])index\s+IN\s*\(([^)]*)\)", re.I)
_INDEX_NAME = re.compile(_NAME)
# Segments whose index= is a field (assignment / comparison), not an index to
# search. tstats … where index=x stays: its segment's command is tstats.
_FIELD_CMDS = frozenset({"eval", "fieldformat", "where"})
_VALID_INDEX = re.compile(r"[a-z0-9_][a-z0-9_-]*")  # Splunk's index name rule (lowercased)
MAX_INDEX_SCAN = 20000  # chars of one snippet read for index names


def _query(spl):
    s = spl.lstrip()
    if s.startswith("|"):
        return spl
    # a generating command written without its pipe (a backticked `tstats …`)
    return ("| " if s.lower().startswith("tstats ") else "search ") + spl


def full_parse_safe(q):
    """parse_only=f may be used: nothing in q can make the parser run or expand
    something beyond resolving lookups and time terms."""
    if "`" in q or "[" in q or _DATAMODEL.search(q):
        return False
    cmds = _CMD.findall(q)
    # every segment must yield a readable command (`|\u200bcollect`, `| stats-evil` don't)
    segments = q.count("|") + (0 if q.lstrip().startswith("|") else 1)
    return len(cmds) == segments and all(c.lower() in _FULL_PARSE_CMDS for c in cmds)


def parse_error(session_key, spl, user=None, timeout=PARSE_TIMEOUT):
    """Splunk's message for SPL its parser rejects, None when it parses. Raises
    when splunkd couldn't be asked (the caller fails open)."""
    import splunk.rest as rest
    q = _query(spl)
    path = f"/servicesNS/{quote(user or 'nobody', safe='')}/{SEARCH_APP}/search/parser"
    resp, content = rest.simpleRequest(path, sessionKey=session_key, method="POST",
                                       postargs={"q": q, "parse_only": "f" if full_parse_safe(q) else "t",
                                                 "output_mode": "json"},
                                       raiseAllErrors=False, timeout=timeout)
    status = int(getattr(resp, "status", 0) or 0)
    if status < 300:
        return None
    if status != 400:  # auth / unknown user (404 "Action forbidden.") / server trouble
        raise RuntimeError(f"parser HTTP {status}")
    msgs = json.loads(content or b"{}").get("messages") or []
    text = "; ".join(str(m.get("text")) for m in msgs
                     if str(m.get("type", "")).upper() in ("FATAL", "ERROR") and m.get("text"))
    if not text:
        raise RuntimeError("parser 400 without a message")
    return _readable(text)


# splunkd sometimes answers with a bare message key ("Missing or malformed
# messages.conf stanza for SEARCHFACTORY:UNKNOWN_OP__sourcetype" for prose
# `| sourcetype=…`, rc13): say what the key means in Splunk's own words.
_STANZA = re.compile(r"Missing or malformed messages\.conf stanza for (\S+)")
_KEY_TEXT = {"SEARCHFACTORY:UNKNOWN_OP": "Unknown search command '{}'."}


def _readable(text):
    def meaning(m):
        key, _, arg = m.group(1).partition("__")
        return _KEY_TEXT[key].format(arg) if key in _KEY_TEXT else m.group(0)
    return _STANZA.sub(meaning, text)


def _rest_get(session_key, path, timeout, **args):
    import splunk.rest as rest
    resp, content = rest.simpleRequest(path, sessionKey=session_key, method="GET",
                                       getargs={"count": 0, "output_mode": "json", **args},
                                       raiseAllErrors=False, timeout=timeout)
    status = int(getattr(resp, "status", 0) or 0)
    if status >= 300:
        raise RuntimeError(f"{path} HTTP {status}")
    return json.loads(content or b"{}").get("entry") or []


def index_counts(session_key, user=None, timeout=PARSE_TIMEOUT):
    """{index name: totalEventCount or None} the analyst sees, or None when there
    is no verdict here (distributed peers: the indexes live there). Raises when
    splunkd couldn't be asked (the caller fails open)."""
    timeout /= 2  # two calls in one slot
    if _rest_get(session_key, "/services/search/distributed/peers", timeout):
        return None
    path = f"/servicesNS/{quote(user or 'nobody', safe='')}/{SEARCH_APP}/data/indexes"
    out = {}
    for e in _rest_get(session_key, path, timeout, datatype="all"):  # metrics indexes too
        try:
            n = int((e.get("content") or {}).get("totalEventCount"))
        except (TypeError, ValueError):
            n = None
        out[str(e.get("name", "")).lower()] = n
    return out or None  # an empty list is no verdict either


def _segments(s):
    """Split on | outside "…" literals in one pass: [(segment, flags)], flags[i]
    True when segment[i] sits inside a literal."""
    out, cur, flags, inside, esc = [], [], [], False, False
    for ch in s:
        before = inside
        if esc:
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == '"':
            inside = not inside
        elif ch == "|" and not inside:
            out.append(("".join(cur), flags))
            cur, flags = [], []
            continue
        cur.append(ch)
        flags.append(before)
    return out + [("".join(cur), flags)]


def index_names(spl):
    """Concrete index names the SPL searches: Splunk-valid names only (no
    wildcards), no _internal-style, none inside a "…" literal or an eval /
    fieldformat / where segment."""
    names = []
    for seg, in_literal in _segments(spl[:MAX_INDEX_SCAN]):
        words = seg.split(None, 1)
        if not words or words[0].lower() in _FIELD_CMDS:
            continue
        for m in _INDEX_EQ.finditer(seg):
            if not in_literal[m.start()]:
                names.append(m.group(1) or m.group(2) or "")
        for m in _INDEX_IN.finditer(seg):
            if not in_literal[m.start()]:
                names += [q or w for q, w in _INDEX_NAME.findall(m.group(1))]
    out = {}
    for n in names:
        n = n.lower()
        if _VALID_INDEX.fullmatch(n) and not n.startswith("_"):
            out[n] = None
    return list(out)


def _prose_tail(spl, ask):
    """A prose snippet's end is a guess: when it parses once ≤PROSE_TAIL trailing
    plain words are dropped, those words were prose, not an SPL error."""
    words = spl.split()
    for n in range(1, min(PROSE_TAIL, len(words) - 1) + 1):
        if not _PLAIN_WORD.match(words[-n]):
            return False
        if not ask(" ".join(words[:-n])):
            return True
    return False


def check(texts, session_key, parse=parse_error, user=None, indexes=index_counts):
    """One list per advice text: [{"spl", "kind": "syntax", "error"}] for each
    snippet the parser rejected, [{"spl", "kind": "index_missing"|"index_empty",
    "index"}] for each index it names that isn't here / has no events (empty
    when all is fine or nothing was checked)."""
    out = [[] for _ in texts]
    seen = {}
    deadline = time.monotonic() + BUDGET
    try:
        snippets = [list(advice_spl(t)) for t in texts]
    except Exception as e:  # noqa: BLE001 — cosmetic flag, fail open
        logger.debug("advice SPL check skipped: %s", e)
        return out
    try:
        named = [[index_names(spl) for spl, _ in sn] for sn in snippets]
        known = None
        if any(n for row in named for n in row):
            known = indexes(session_key, user, min(PARSE_TIMEOUT, deadline - time.monotonic()))
        for i, sn in enumerate(snippets):
            for (spl, _), names in zip(sn, named[i]):
                for name in names if known else ():
                    if any(m.get("index") == name for m in out[i]):
                        continue
                    if name not in known:
                        out[i].append({"spl": spl, "kind": "index_missing", "index": name})
                    elif known[name] == 0:
                        out[i].append({"spl": spl, "kind": "index_empty", "index": name})
    except Exception as e:  # noqa: BLE001 — cosmetic flag, fail open
        logger.debug("advice SPL index check skipped: %s", e)
        out = [[] for _ in texts]

    def ask(spl):
        if spl not in seen:
            left = deadline - time.monotonic()
            if len(seen) >= MAX_SNIPPETS or left < MIN_CALL:
                raise TimeoutError("advice SPL check budget spent")
            seen[spl] = parse(session_key, spl, user, min(PARSE_TIMEOUT, left))
        return seen[spl]

    try:
        for i, sn in enumerate(snippets):
            for spl, prose in sn:
                err = ask(spl)
                if err and not (prose and _prose_tail(spl, ask)):
                    out[i].append({"spl": spl, "kind": "syntax", "error": err})
    except Exception as e:  # noqa: BLE001 — cosmetic flag, fail open
        logger.debug("advice SPL check stopped: %s", e)
    return out


def mark_clusters(clusters, session_key, user=None, parse=parse_error, indexes=index_counts):
    """Triage: cluster["spl_check"] for a recommendation with rejected SPL.
    Cosmetic: any failure leaves the clusters unmarked, never fails triage."""
    try:
        texts = [c.get("recommendation") for c in clusters]
        marks = check(texts, session_key, parse, user, indexes)
    except Exception as e:  # noqa: BLE001 — cosmetic flag, fail open
        logger.debug("advice SPL check skipped: %s", e)
        return
    for c, errs in zip(clusters, marks):
        if errs:
            c["spl_check"] = errs


def mark_actions(result, session_key, user=None, parse=parse_error, indexes=index_counts,
                 field="recommended_actions"):
    """Investigation (recommended_actions) / explain (investigation):
    result["spl_check"] = {item index: [...]}. Cosmetic: any failure leaves the
    result unmarked, never fails the analysis."""
    try:
        actions = result.get(field) if isinstance(result, dict) else None
        if not isinstance(actions, list):
            return
        marks = {str(i): e for i, e in enumerate(check(actions, session_key, parse, user, indexes)) if e}
    except Exception as e:  # noqa: BLE001 — cosmetic flag, fail open
        logger.debug("advice SPL check skipped: %s", e)
        return
    if marks:
        result["spl_check"] = marks
