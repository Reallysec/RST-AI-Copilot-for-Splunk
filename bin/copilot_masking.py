# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Field masking — redact sensitive values before sending to the LLM.

Mirrored from RST Elastic AI Copilot field_masking.py. Splunk side drops the
license-feature gating: mode comes from copilot.conf [masking] mode (or the
RST_MASKING_MODE env override), default 'cloud' (safest).

Three modes:
  cloud      Strong redaction. For a Cloud LLM (Volcengine Ark / OpenAI over
             the internet). IPs → /24, emails → ***@domain, secrets/auth/
             tokens → REDACTED, phones → REDACTED.
  private    Moderate. For self-hosted LLM. IPs → /16, partial email,
             secrets/tokens still REDACTED.
  airgapped  No redaction. For a fully on-prem / air-gapped LLM.

Reversible placeholders (cloud and private): the lossy shapes above
(`10.10.20.x`, `j***n`, `***@corp.com`; private `10.10.x.x`, `jc***n`) collide — two hosts in one /24 or two users with the
same first/last letter look identical — so a value the model copies into an
SPL condition can't be put back, and the search runs against the placeholder.
While a request has a Vault active (begin_vault), each distinct real IP / user
/ email gets its own numbered placeholder for that run instead: `10.10.20.x#1`,
`10.10.20.x#2`, `j***n#1`, `***@corp.com#1` (private: `10.10.x.x#1`). The shape stays readable; the
number makes it unambiguous; and no placeholder matches a value pattern, so
masking text that already holds one never re-masks it. The mapping lives only in this process's memory (plus an
encrypted hand-off to the agent's tool subprocess, see Vault.share), is never
logged, audited or sent to the LLM, and dies with the request. Tools restore
real values right before executing a search (Vault.unmask_spl, then the
read-only guard re-checks the final SPL); handlers restore them in the model's
answer for the analyst's own UI. Without an active Vault (and always in
airgapped mode, which masks nothing) masking keeps the old lossy shapes.
"""

import ipaddress
import json
import os
import re
import tempfile
import threading
from copy import deepcopy
from typing import Any

MODE_CLOUD = "cloud"
MODE_PRIVATE = "private"
MODE_AIRGAPPED = "airgapped"
VALID_MODES = (MODE_CLOUD, MODE_PRIVATE, MODE_AIRGAPPED)

_B = r"(?:^|[._])"
# Credential key names. A prefix is allowed only on the long forms
# (pgpassword, db_passphrase) so `bypass` / `compass` / `passed` stay out;
# `pass` itself needs a boundary (`db_pass`, `pass`).
_SECRET_NAMES = (r"(?:[a-z]*pass(?:word|phrase|wd)|pass|pwd|secret(?:[._]?(?:access[._]?)?key)?|api_?key"
                 r"|token|access_?token|refresh_?token|bearer_?token|id_?token|csrf_?token|session_?id"
                 r"|client_?secret|private_?key|credentials?)")
_SECRET_NAMES_B = _B + _SECRET_NAMES
_FIELD_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(_B + r"(?:client|source|destination|host|server)\.?ip$", re.I), "ip"),
    (re.compile(_B + r"(?:src_?ip|dst_?ip|dest_?ip|remote_?addr)$", re.I), "ip"),
    (re.compile(_B + r"ip(?:_address)?$", re.I), "ip"),
    (re.compile(_B + r"(?:user\.email|email|mail|sender|recipient)$", re.I), "email"),
    # CIM user / src_user / dest_user / user_name, Windows Account_Name /
    # TargetUserName / SubjectUserName / SamAccountName, auditd acct, any
    # *User / *UserName (CallerUserName, TargetUser).
    # Also custom names: UserId / user_id, actor, principal(Name), initiator.
    (re.compile(_B + r"(?:[a-z]*user(?:[._]?(?:name|id))?|login|account(?:[._]?name)?|owner|acct"
                     r"|sam[._]?account[._]?name|actor|principal(?:[._]?name)?|initiator)$", re.I), "user"),
    (re.compile(_B + r"authorization$", re.I), "auth"),
    (re.compile(_B + r"cookie$", re.I), "cookie"),
    (re.compile(_SECRET_NAMES_B + "$", re.I), "secret"),
    (re.compile(r"^auth$", re.I), "secret"),  # exact key only: `oauth`, `auth_type` aren't
    (re.compile(_B + r"(?:phone|mobile|tel|cellphone)$", re.I), "phone"),
    (re.compile(_B + r"(?:credit_?card|card_?number|ccn|iban|swift)$", re.I), "card"),
    (re.compile(
        _B + r"(?:id_?card|ssn|national_?id|passport|driver_?license|drivers_?license|"
        r"tax_?id|身份证|护照|驾照)$",
        re.I,
    ), "national_id"),
]

_VALUE_PATTERNS = {
    # `tail`: more dotted numbers glued on. One part <= 65535 is a port
    # (tcpdump `10.1.2.3.443`); more, or an OID root, is not an address (_ipv4).
    "ipv4": re.compile(r"(?<![\w.])(?P<ip>(?:\d{1,3}\.){3}\d{1,3})(?P<tail>(?:\.\d+)*)(?!\w|\.\d)"),
    # IPv6 candidates (incl. `::` compression and an embedded IPv4 tail); each
    # is validated by ipaddress, so MACs (6 groups), times (12:34:56) and a bare
    # SPL `::` don't count.
    "ipv6": re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{1,4})?"
                       r"(?:%\w+)?(?!\w|:[0-9A-Fa-f:]|\.\d)"),
    # A `:` that doesn't continue the address may follow it (scp
    # `root@2001:db8::5:/tmp`, a line ending `…::5:`); the candidate then
    # carries that colon and _ipv6 masks the address in front of it.
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    "long_hex": re.compile(r"\b[a-fA-F0-9]{32,}\b"),
    # `Bearer <token>` / `Basic <b64>`. The token is one run that may only END
    # in `=` padding, so it never runs into the next `key=` (the old
    # `[...=]{8,}` turned `token_type=bearer pwdLastSet=1330` into a redaction
    # of pwdLastSet). See _redact_auth for the context rule.
    "auth_header": re.compile(r"""(?i)(?P<ctx>\b(?:proxy-)?authorization["']?\s*[:=]\s*["']?)?"""
                              r"""\b(?:bearer|basic)\s+(?P<tok>[A-Za-z0-9+/._~-]+=*)(?![\w=+/.~-])"""),
    "cn_phone": re.compile(r"\b1[3-9]\d{9}\b"),
    # Credit cards with or without separators: 4×4 groups (Visa/MC/Discover) and
    # Amex 15-digit (4-6-5). Catches "4111 1111 1111 1111" / "4111-1111-...".
    "credit_card": re.compile(
        r"\b(?:\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{1,4}|\d{4}[ -]?\d{6}[ -]?\d{5})\b"
    ),
    # US SSN with a separator (NNN-NN-NNNN / NNN NN NNNN). Contiguous 9-digit
    # runs are intentionally not matched — too ambiguous with ordinary IDs.
    "ssn": re.compile(r"\b\d{3}[ -]\d{2}[ -]\d{4}\b"),
    "saas_key": re.compile(
        r"\b(?:"
        r"sk[_-](?:live|test)[_-][A-Za-z0-9]{8,}"
        r"|pk[_-](?:live|test)[_-][A-Za-z0-9]{8,}"
        r"|sk-[A-Za-z0-9_-]{16,}"
        r"|AKIA[0-9A-Z]{16}"
        r"|ASIA[0-9A-Z]{16}"
        r"|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}"
        r"|ghu_[A-Za-z0-9]{20,}|ghr_[A-Za-z0-9]{20,}"
        r"|glpat-[A-Za-z0-9_-]{20,}"
        r"|AIza[0-9A-Za-z_-]{20,}"
        r"|xox[abprs]-[A-Za-z0-9-]{10,}"
        r")\b"
    ),
}
# ASCII \b / \w / \d / \s: with Unicode classes a CJK letter counts as a word
# character, so `源地址10.1.2.3的连接` or `邮箱bob@corp.com` had no word boundary
# and went out unmasked. Chinese text around values is the common case here.
_VALUE_PATTERNS = {k: re.compile(p.pattern, (p.flags & ~re.UNICODE) | re.ASCII)
                   for k, p in _VALUE_PATTERNS.items()}

_NUMERIC_REDACT_CATEGORIES = ("auth", "cookie", "secret", "card", "national_id", "phone")


def resolve_mode(conf_mode: str | None, request_mode: str | None = None) -> str:
    """Precedence: env override (admin lock) > per-request override > conf value
    > default cloud. The env var lets an admin pin a mode the UI can't loosen;
    request_mode lets an analyst tighten/loosen per query within that bound."""
    env = os.environ.get("RST_MASKING_MODE", "").strip().lower()
    if env in VALID_MODES:
        return env
    if request_mode and request_mode.strip().lower() in VALID_MODES:
        return request_mode.strip().lower()
    if conf_mode and conf_mode.strip().lower() in VALID_MODES:
        return conf_mode.strip().lower()
    return MODE_CLOUD


def mask_text(text: str, mode: str) -> str:
    """Mask sensitive content in a free-form string (raw event / log line).
    If it parses as JSON, mask structurally; otherwise content-mask the text."""
    if mode == MODE_AIRGAPPED or not text:
        return text
    stripped = text.strip()
    if stripped and stripped[0] in "{[":
        try:
            obj = json.loads(stripped)
            return json.dumps(mask_doc(obj, mode), ensure_ascii=False)
        # RecursionError: deeply-nested JSON (a few thousand brackets, well under
        # the input length caps) overflows both json.loads and the mask_doc walk.
        # Uncaught it becomes a 500 — a cheap remote DoS for any authed analyst.
        # Fall back to flat content masking on any parse/structure fault.
        except (ValueError, TypeError, RecursionError):
            pass
    with _RiskDoc():
        return _known(_risk_document(_mask_by_content(text, mode), mode))


def _known(obj):
    """Second pass while a vault is active: every value the field rules just
    tokenised (a user from `user` / `Account_Name`) is masked wherever else it
    appears in the same payload — `_raw`, other columns, a Windows profile path
    (Users/j.chen). A one-pass walk misses those (and depends on key order)."""
    v = _active()
    return v.mask_known_obj(obj) if v is not None else obj


def mask_doc(doc: Any, mode: str) -> Any:
    """Deep-copy a dict/list and mask sensitive values per mode."""
    if mode == MODE_AIRGAPPED:
        return doc
    try:
        # One known-value pass over the whole result, not one per nesting level.
        if not isinstance(doc, (dict, list)):
            return doc
        with _RiskDoc():
            return _known(_risk_document(_mask_doc(doc, mode), mode))
    except RecursionError:
        # Pathologically deep input overflows deepcopy/_walk before the depth
        # guard can act. Fail CLOSED (redact) rather than leak the raw doc.
        return "[REDACTED]"


def _mask_doc(doc: Any, mode: str) -> Any:
    if isinstance(doc, dict):
        out = deepcopy(doc)
        _walk(out, prefix="", mode=mode)
        return out
    if isinstance(doc, list):
        return [_mask_doc(x, mode) if isinstance(x, (dict, list)) else _mask_value("", x, mode) for x in doc]
    return doc


def mask_samples(samples: list, mode: str) -> list:
    """Mask a list of sample scalar values (field-dictionary samples) by CONTENT
    only. Prefer mask_field_samples when the field name is known — content-only
    masking misses sensitively-NAMED fields whose values dodge the value regexes
    (e.g. a 'password' field holding 'Spring2024', an 'ssn' with no separators)."""
    if mode == MODE_AIRGAPPED:
        return samples
    return _known([_mask_by_content(s, mode) if isinstance(s, str) else s for s in samples])


def mask_field_samples(field: str, samples: list, mode: str) -> list:
    """Mask schema sample values with FIELD-NAME awareness: routes each sample
    through _mask_value(field, ...) so a sensitively-named field redacts by
    category (auth/secret/card/national_id → [REDACTED], user/email/ip masked)
    even when the raw value matches no content pattern. This is what should feed
    the LLM schema context, so a `password`/`ssn`/`username` sample never leaves
    in plaintext just because its value looked innocuous."""
    if mode == MODE_AIRGAPPED:
        return samples
    out = []
    for s in samples:
        if isinstance(s, str):
            masked = _mask_value(field, s, mode)
            out.append(masked if isinstance(masked, str) else str(masked))
        else:
            out.append(s)
    return _known(out)


# --- SPL stats/rename provenance masking -----------------------------------
# `stats ... by f` rows are flat labeled dicts, so mask_doc already masks them by
# column name. The gap: SPL that RENAMES a sensitive field (`rename src_ip AS x`,
# `stats values(user) AS who`) produces a column whose NAME no longer matches any
# field pattern, so a username/renamed value would leak. This is the Splunk
# analog of the Elastic app's mask_aggregations: recover each output column's
# SOURCE field from the query, then mask the cell by that source's name.

# func(src) AS dst  — stats / timechart / eventstats aggregation renames.
_AS_FUNC = re.compile(r'\b\w+\(\s*([A-Za-z_][\w.]*)\s*\)\s+as\s+"?([A-Za-z_][\w.]*)"?', re.I)
# | rename ... (up to the next pipe) — then split into `src AS dst` pairs.
_RENAME_SEG = re.compile(r'\|\s*rename\s+(.+?)(?=\||$)', re.I | re.S)
_RENAME_PAIR = re.compile(r'([A-Za-z_][\w.]*)\s+as\s+"?([A-Za-z_][\w.]*)"?', re.I)


def spl_alias_map(spl: str) -> dict:
    """output_column -> source_field for renamed columns in `spl`. Only simple
    field renames are tracked (aggregation `func(src) AS dst` and `rename src AS
    dst`); wildcards, eval expressions, and count() carry no maskable source."""
    amap: dict = {}
    if not spl:
        return amap
    for m in _AS_FUNC.finditer(spl):
        src, dst = m.group(1), m.group(2)
        if src.lower() != "count":  # count() has no field argument
            amap[dst] = src
    for seg in _RENAME_SEG.finditer(spl):
        for pm in _RENAME_PAIR.finditer(seg.group(1)):
            src, dst = pm.group(1), pm.group(2)
            if "*" not in src and "*" not in dst:
                amap[dst] = src
    return amap


# chart / timechart / xyseries turn a field's VALUES into column names
# (`timechart count by user` -> columns j.chen, jdoe). Those keys are data.
_CHART_SEG = re.compile(r'\|\s*(timechart|chart)\b([^|]*)', re.I)
_BY_FIELDS = re.compile(r'\bby\s+"?([A-Za-z_][\w.]*)"?(?:\s*,?\s*"?([A-Za-z_][\w.]*)"?)?', re.I)
_XYSERIES = re.compile(r'\|\s*xyseries\s+(?:\w+=\S+\s+)*"?([A-Za-z_][\w.]*)"?\s+"?([A-Za-z_][\w.]*)"?', re.I)
_NOT_SPLIT_COLS = {"_time", "_span", "_spandays", "NULL", "OTHER"}


def spl_split_field(spl: str):
    """(row_field, split_field) when the last chart / timechart / xyseries in
    `spl` names columns after split_field's values, else None."""
    found = None
    for m in _CHART_SEG.finditer(spl or ""):
        cmd, body = m.group(1).lower(), m.group(2)
        by = _BY_FIELDS.search(body)
        if not by:
            continue
        over = re.search(r'\bover\s+"?([A-Za-z_][\w.]*)', body, re.I)
        if cmd == "timechart":
            found = ("_time", by.group(1))
        elif over:
            found = (over.group(1), by.group(1))
        elif by.group(2):
            found = (by.group(1), by.group(2))
    for m in _XYSERIES.finditer(spl or ""):
        found = (m.group(1), m.group(2))
    return found


def _mask_split_keys(row: dict, row_field: str, split_field: str, mode: str) -> dict:
    out = {}
    for col, val in row.items():
        key = col
        if isinstance(col, str) and col not in _NOT_SPLIT_COLS and col != row_field:
            key = _mask_value(split_field, col, mode)
            key = key if isinstance(key, str) else col
            n = 2
            while key in out:  # two values sharing a lossy shape (no vault): keep both columns
                key, n = f"{key}~{n}", n + 1
        out[key] = val
    return out


def mask_spl_rows(spl, rows: list, mode: str) -> list:
    """Mask SPL result rows with column provenance recovered from `spl`
    (spl_provenance). A column the SPL doesn't create is masked by its own name
    (== mask_doc per cell), so ordinary `stats ... by field` is unchanged.
    Fail closed: with no SPL, or after a command whose output can't be traced,
    every column not named as non-sensitive gets the strictest masking."""
    if mode == MODE_AIRGAPPED:
        return rows
    with _RiskDoc():
        return _mask_spl_rows(spl, rows, mode)


def _mask_spl_rows(spl, rows: list, mode: str) -> list:
    defs, opaque = spl_provenance(spl)
    split = spl_split_field(spl) if isinstance(spl, str) else None
    out = []
    for r in rows:
        if not isinstance(r, dict):
            out.append(_mask_unknown(r, mode) if isinstance(r, str) else _mask_doc(r, mode))
            continue
        if split:
            r = _mask_split_keys(r, split[0], split[1], mode)
        masked = {}
        for col, val in r.items():
            col_s = str(col)
            fm = _FUNC_COL.match(col_s)
            if col_s in defs:
                bases = defs[col_s]
            elif fm:
                bases = defs.get(fm.group(1), _untraced(fm.group(1), opaque))
            else:
                bases = frozenset({_UNKNOWN if opaque else col_s})
            if isinstance(val, dict):
                masked[col] = _mask_doc(val, mode)  # the known-value pass runs once below
            else:
                safe = col_s not in defs and (col_s.lower() in _SAFE_COLS or col_s.startswith(("date_", "_")))
                masked[col] = _mask_cell(col_s, bases, safe, val, mode)
        # A risk object column next to its type column: by that row's type.
        kinds = {k: kd for k, kd in _risk_kinds(r).items() if k not in defs and k in masked}
        if kinds:
            system_vals = _risk_system_values(r, kinds)
            for k, kd in kinds.items():
                if not isinstance(r[k], dict):
                    masked[k] = _mask_risk(k, kd, r[k], mode, system_vals)
        out.append(masked)
    # after ALL columns: a user tokenised in `user` is masked in `_raw` too
    return _known(_risk_document(out, mode))


# --- Result-row provenance (egress of rows the analyst saw in clear) --------
# The chat preview returns real rows; whatever forwards them to the model
# (explain-results, per-row explain / investigate, triage) masks them here, by
# the field each column CAME FROM. Beyond spl_alias_map: chained renames,
# `eval who=user` / `coalesce(user, src_user)`, `values(user)` without AS, and
# columns whose origin can't be known (lookup OUTPUT, rex groups, inputlookup,
# join / append …). Fail closed: an unknown column — or every column when the
# SPL is missing — gets the strictest masking (_mask_unknown) unless its name
# is a known non-sensitive field.
_UNKNOWN = "?"
# Commands whose output columns can't be traced from the SPL text.
_OPAQUE_CMDS = {"inputlookup", "inputcsv", "lookup", "spath", "extract", "kv", "kvform", "xmlkv", "multikv",
                "xpath", "join", "append", "appendcols", "appendpipe", "union", "multisearch", "transpose",
                "untable", "fromjson", "foreach", "map", "collect", "loadjob", "savedsearch", "datamodel",
                "from", "pivot", "rest", "mstats",
                "xyseries", "selfjoin", "tojson", "autoregress", "delta", "accum", "geostats", "anomalies",
                "cluster", "kmeans", "predict", "metadata", "dbinspect", "eventcount"}
# Commands that add columns with fixed names holding numbers, times or places
# (no person, secret or address): pass-through plus those columns.
_NUMERIC_OUT = {"transaction": ("duration", "eventcount", "closed_txn", "field_match_sum"),
                "addinfo": ("info_min_time", "info_max_time", "info_sid", "info_search_time")}
_GEO_COLS = ("City", "Country", "Region", "lat", "lon", "Continent", "MetroCode", "Timezone")
# Change a column's values in place (format, split, join): it keeps its provenance.
_IN_PLACE_CMDS = {"nomv", "makemv", "mvcombine"}
_OPTION = re.compile(r"\b(\w+)\s*=\s*(\"[^\"]*\"|[^\s,]+)")
_STRCAT_ARG = re.compile(r'"(?:[^"\\]|\\.)*"|\S+')
_AGG_CMDS = {"stats", "eventstats", "streamstats", "chart", "timechart", "tstats", "top", "rare", "sistats",
             "sichart", "sitimechart", "geostats"}
# Commands that pass the columns through as they are (rename / eval / stats /
# rex / lookup are traced). Any other command may create a column the SPL text
# doesn't name (strcat, iplocation, transaction …): opaque.
_KEEP_CMDS = {"search", "where", "table", "fields", "sort", "dedup", "head", "tail", "bin", "bucket", "fillnull",
              "mvexpand", "reverse", "regex", "uniq", "makeresults"}
# Aggregates whose value is a number, not the field's values.
_COUNT_FUNCS = {"count", "c", "dc", "distinct_count", "estdc", "estdc_error"}
# Names that never hold a person, secret or address (the strict rule skips them
# when the column comes from the events, not when the SPL creates it).
_SAFE_COLS = {"_time", "_indextime", "_span", "_spandays", "_raw", "host", "source", "sourcetype", "index",
              "splunk_server", "count", "linecount", "punct", "eventtype", "tag", "eventcode", "eventid",
              "signature", "signature_id", "rule_name", "search_name", "severity", "action", "status", "app",
              "process", "process_name", "new_process_name", "parent_process_name", "process_command_line",
              "commandline", "image", "parentimage", "dest", "dvc", "url", "uri_path", "http_method",
              "percent", "total", "logon_type", "category", "vendor_product", "mitre", "description"}
_FUNC_COL = re.compile(r"^\w+\(\s*([A-Za-z_][\w.]*)\s*\)$")
_EVAL_REF = re.compile(r"'([^']+)'|\"(?:[^\"\\]|\\.)*\"|([A-Za-z_][\w.]*)(\s*\()?")
_EVAL_WORDS = {"and", "or", "not", "xor", "like", "in", "true", "false", "null"}
_REX_GROUP = re.compile(r"\(\?P?<([A-Za-z_]\w*)>")
_LOOKUP_OUT = re.compile(r"\bOUTPUT(?:NEW)?\b(.*)$", re.I | re.S)
_NAME_TOKEN = r'("[^"]*"|[\w.*]+)'
_FIELD_AS = re.compile(_NAME_TOKEN + r"(?:\s+as\s+" + _NAME_TOKEN + r")?", re.I)
_PROV_RENAME = re.compile(_NAME_TOKEN + r"\s+as\s+" + _NAME_TOKEN, re.I)
_AGG_CALL = re.compile(r"\b(\w+)\s*\(")
_AS_NAME = re.compile(r"\s+as\s+" + _NAME_TOKEN, re.I)
_BARE_COUNT = re.compile(r"(?<![\w(])(?:count|c)\s+as\s+" + _NAME_TOKEN, re.I)


def _agg_calls(body: str):
    """(column, function, argument text) for each `func(…) [AS name]` in a
    stats-like body; nested calls (`values(eval(lower(user)))`) stay one."""
    i = 0
    while m := _AGG_CALL.search(body, i):
        depth, j, quote = 0, m.end() - 1, None
        while j < len(body):
            ch = body[j]
            if quote:
                if ch == "\\":
                    j += 1
                elif ch == quote:
                    quote = None
            elif ch in "\"'":
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if not depth:
                    break
            j += 1
        as_m = _AS_NAME.match(body, j + 1)
        col = as_m.group(1).strip('"') if as_m else body[m.start():j + 1]
        i = as_m.end() if as_m else j + 1
        yield col, m.group(1).lower(), body[m.end():j]


def _split_top(text: str, sep: str) -> list:
    """Split on ``sep`` outside quotes, brackets and parentheses."""
    out, buf, depth, quote, i = [], [], 0, None, 0
    while i < len(text):
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and i + 1 < len(text):
                buf.append(text[i + 1])
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            buf.append(ch)
        elif ch in "[(":
            depth += 1
            buf.append(ch)
        elif ch in "])":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == sep and depth == 0:
            out.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    out.append("".join(buf))
    return out


def _eval_sources(expr: str) -> list:
    refs = []
    for m in _EVAL_REF.finditer(expr):
        if m.group(1):
            refs.append(m.group(1))
        elif m.group(2) and not m.group(3) and m.group(2).lower() not in _EVAL_WORDS:
            refs.append(m.group(2))
    return refs


def _untraced(name, opaque):
    return frozenset({_UNKNOWN, name}) if opaque else frozenset({name})


def spl_provenance(spl):
    """(defs, opaque): defs maps a column the SPL creates to the base fields it
    came from ('?' = unknown origin); opaque is True when the SPL is missing or
    has a command whose output columns can't be traced."""
    if not isinstance(spl, str) or not spl.strip():
        return {}, True
    defs: dict = {}
    opaque = False

    def base(n):
        # An untraced name after an opaque command may be anything (opaque is
        # read now: a column traced before that command keeps its origin).
        return defs.get(n, _untraced(n, opaque))

    def resolve(names):
        out = set()
        for n in names:
            fm = _FUNC_COL.match(n)
            n = fm.group(1) if fm else n
            # Cut out of the whole event: could be anything.
            out |= {_UNKNOWN} if n == "_raw" else base(n)
        return frozenset(out)

    for i, seg in enumerate(_split_top(spl, "|")):
        seg = seg.strip()
        if not seg:
            continue
        words = seg.split(None, 1)
        cmd, body = words[0].lower(), (words[1] if len(words) > 1 else "")
        if "`" in seg:  # a macro: expands to anything
            opaque = True
            continue
        if i == 0 and cmd not in _OPAQUE_CMDS | _AGG_CMDS | {"rename", "eval", "rex"}:
            continue  # the base search: fields come from the events as named
        opts = {k.lower(): v.strip('"') for k, v in _OPTION.findall(body)}

        def numeric(col):  # adds nothing sensitive; an earlier `eval City=user` is kept,
            # and after an opaque command a same-named column it made may survive
            # (iplocation leaves City alone when the IP doesn't resolve).
            defs[col] = defs.get(col, _untraced(col, True) if opaque else frozenset())
        if cmd in _NUMERIC_OUT:
            for c in _NUMERIC_OUT[cmd]:
                numeric(c)
        elif cmd == "addtotals":
            numeric(opts.get("fieldname", "Total"))
        elif cmd == "rangemap":  # field= names the input; the output is always `range`
            numeric("range")
        elif cmd == "iplocation":
            for c in _GEO_COLS:
                numeric(opts.get("prefix", "") + c)
        elif cmd == "fieldformat":  # x=<expr>: like eval, on top of what x already was
            dst, _, expr = body.partition("=")
            dst = dst.strip().strip("\"'")
            if dst:
                defs[dst] = base(dst) | resolve(_eval_sources(expr))
        elif cmd == "convert":  # func(x) AS y: y is x; without AS x changes in place
            for col, _func, args in _agg_calls(body):
                if "(" not in col:
                    defs[col] = resolve(_eval_sources(args))
        elif cmd == "strcat":  # strcat [opt=v] src… dest: dest is the sources; literals add nothing
            args = _STRCAT_ARG.findall(_OPTION.sub(" ", body))
            if args:
                defs[args[-1].strip('"')] = resolve([a for a in args[:-1] if not a.startswith('"')])
        elif cmd == "spath":  # without output= the columns are the JSON keys, named as auto-kv names them
            if "output" in opts:
                defs[opts["output"]] = frozenset({_UNKNOWN})
        elif cmd in _IN_PLACE_CMDS:
            pass
        elif cmd in _OPAQUE_CMDS:
            out = _LOOKUP_OUT.search(body) if cmd == "lookup" else None
            if out:  # OUTPUT f [AS g], …: those columns are unknown; opaque stays as it was
                for fm in _FIELD_AS.finditer(out.group(1)):
                    defs[(fm.group(2) or fm.group(1)).strip('"')] = frozenset({_UNKNOWN})
                if "*" in out.group(1):  # OUTPUT * / f*: names not in the SPL
                    opaque = True
            else:
                opaque = True
        elif cmd == "rename":
            if "*" in body:  # user* AS acct*: the new names can't be listed
                opaque = True
                continue
            for pm in _PROV_RENAME.finditer(body):
                defs[pm.group(2).strip('"')] = resolve([pm.group(1).strip('"')])
        elif cmd in _AGG_CMDS:
            for m in _BARE_COUNT.finditer(body):
                defs[m.group(1).strip('"')] = frozenset()
            for col, func, args in _agg_calls(body):
                defs[col] = frozenset() if func in _COUNT_FUNCS else resolve(_eval_sources(args))
        elif cmd == "eval":
            for assign in _split_top(body, ","):
                if "=" not in assign:
                    continue
                dst, expr = assign.split("=", 1)
                dst = dst.strip().strip("\"'")
                if dst:
                    defs[dst] = resolve(_eval_sources(expr))
        elif cmd == "rex":
            if not re.search(r"\bmode\s*=\s*sed\b", body, re.I):
                for g in _REX_GROUP.findall(body):
                    defs[g] = frozenset({_UNKNOWN})
        elif cmd not in _KEEP_CMDS:
            opaque = True
    return defs, opaque


def mask_result_text(text: str, spl, mode: str) -> str:
    """A search-result row (JSON object) or rows (array) the chat page hands
    on — per-row explain / investigate — masked by column provenance from the
    turn's ``spl`` (mask_spl_rows; None = fail closed). Text that isn't JSON
    gets the strict rule."""
    if mode == MODE_AIRGAPPED or not isinstance(text, str):
        return text
    try:
        obj = json.loads(text)
    except ValueError:
        return _known(_mask_unknown(text, mode))
    if isinstance(obj, dict):
        obj = mask_spl_rows(spl, [obj], mode)[0]
    elif isinstance(obj, list):
        obj = mask_spl_rows(spl, obj, mode)
    else:
        obj = _known(_mask_unknown(obj, mode))
    return json.dumps(obj, ensure_ascii=False)


_CAT_RANK = {"auth": 0, "cookie": 0, "secret": 0, "card": 0, "national_id": 0, "phone": 1, "email": 2,
             "user": 3, "ip": 4}


def _category(field: str):
    for pattern, category in _FIELD_PATTERNS:
        if pattern.search(field):
            return category
    return None


# A value that could be a person: up to six name-like words (a login, a
# display name with particles such as "Maria de la Cruz Lopez", DOMAIN\user),
# not a number, time, path or long hex digest.
_NAMEISH = re.compile(r"(?=[^\s]*[^\W\d_])[^\s/:=<>|\"'()\[\]{}]{1,64}(?:[ \t]+[^\s/:=<>|\"'()\[\]{}]{1,64}){0,5}")
_HEXISH = re.compile(r"[0-9A-Fa-f]{16,}")


def _mask_unknown(value, mode: str):
    """Strictest masking for a value whose field is unknown: content rules,
    then a name-like value is masked as a user."""
    if not isinstance(value, str):
        return _mask_value("", value, mode)
    out = _mask_by_content(value, mode)
    v = value.strip()
    if out != value or not v or _HEXISH.fullmatch(v) or not _NAMEISH.fullmatch(v):
        return out
    return _mask_user(value, mode)


def _mask_cell(col: str, bases, unknown_ok: bool, val, mode: str):
    """One cell by its provenance: the most sensitive category among its base
    fields and its own name (`client_secret` out of a lookup is still a
    secret), else strict when the origin is unknown, else by content. No bases
    = a count (`dc(user) AS n_users`): content only."""
    if not bases:
        return [_mask_value("", v, mode) for v in val] if isinstance(val, list) else _mask_value("", val, mode)
    named = sorted(((_CAT_RANK.get(c, 9), b) for b in set(bases) | {col} if b != _UNKNOWN and (c := _category(b))))
    if named:
        src = named[0][1]
        return [_mask_value(src, v, mode) for v in val] if isinstance(val, list) else _mask_value(src, val, mode)
    if (_UNKNOWN in bases and not unknown_ok) or any(_is_risk_key(b) for b in bases):
        return [_mask_unknown(v, mode) for v in val] if isinstance(val, list) else _mask_unknown(val, mode)
    return [_mask_value(col, v, mode) for v in val] if isinstance(val, list) else _mask_value(col, val, mode)



# `field=value` / `field!="value"` / `field=="value"` (eval/where) in SPL text.
_SPL_LIT = r'"(?:[^"\\]|\\.)*"|[^\s|()\[\]",=]+'
_SPL_PAIR = re.compile(r'(?<![\w.])([A-Za-z_][\w.]*)(\s*[!=]?=\s*)(' + _SPL_LIT + ')')
# `field IN (a, "b", c)`
_SPL_IN = re.compile(r'(?<![\w.])([A-Za-z_][\w.]*)(\s+IN\s*\()([^()]*)(\))', re.I)
_SPL_IN_ITEM = re.compile(_SPL_LIT)


def mask_spl(spl: str, mode: str) -> str:
    """Mask the literal values in an SPL string going back to the LLM (earlier
    turns, worked examples, session memory). A finished SPL can hold real values
    restored from placeholders, and `user="jchen"` matches no content pattern,
    so each `field=value` / `field IN (...)` value is masked by its field name
    first; under a vault, the values that registered are then masked wherever
    else they appear (`match(_raw, "jchen")`), and the rest by content."""
    if mode == MODE_AIRGAPPED or not spl:
        return spl
    with _RiskDoc():
        return _risk_document(_mask_spl(spl, mode), mode)


def _mask_spl(spl: str, mode: str) -> str:
    spl = strip_tokens(spl)  # an SPL saved before tokens were stripped at restore

    def lit(field, val):
        q = val.startswith('"')
        inner = val[1:-1] if q else val
        masked = _mask_value(field, inner, mode)
        if masked == inner:
            return val
        return f'"{masked}"' if q else masked

    def pair(m):
        field, op, val = m.groups()
        return f"{field}{op}{lit(field, val)}"

    def in_list(m):
        field, head, items, tail = m.groups()
        return field + head + _SPL_IN_ITEM.sub(lambda i: lit(field, i.group(0)), items) + tail

    out = _SPL_PAIR.sub(pair, _SPL_IN.sub(in_list, spl))
    if _active() is not None:
        out = _active().mask_known(out)
    return _mask_by_content(out, mode)


# Cap recursion so a pathologically deep doc can't blow the Python stack
# (RecursionError → 500) on any mask_doc caller, not just the mask_text path.
# Real events nest only a handful of levels; anything deeper is redacted whole
# (fail closed: it would otherwise reach the LLM unmasked).
_MAX_MASK_DEPTH = 50


def _walk(node: Any, prefix: str, mode: str, depth: int = 0) -> None:
    if isinstance(node, dict):
        kinds = _risk_kinds(node)
        system_vals = _risk_system_values(node, kinds)
        users = {}   # risk object masked here, as written -> its mask
        prev = getattr(_RISK_LOCAL, "safe", frozenset())
        _RISK_LOCAL.safe = prev | system_vals
        try:
            for key in list(node.keys()):
                path = f"{prefix}.{key}" if prefix else key
                v = node[key]
                if key in kinds and not isinstance(v, dict):
                    node[key] = _mask_risk(key, kinds[key], v, mode, system_vals)
                    pairs = zip(v, node[key]) if isinstance(v, list) else [(v, node[key])]
                    users.update((r, m) for r, m in pairs if isinstance(r, str) and r.strip() and m != r)
                elif isinstance(v, (dict, list)) and depth + 1 >= _MAX_MASK_DEPTH:
                    node[key] = "[REDACTED]"
                elif isinstance(v, dict):
                    _walk(v, path, mode, depth + 1)
                elif isinstance(v, list):
                    node[key] = [_mask_in_list(path, item, mode, depth + 1) for item in v]
                else:
                    node[key] = _mask_value(path, v, mode)
        finally:
            _RISK_LOCAL.safe = prev
        _mask_named_pairs(node, mode)
        if users and _active() is not None:
            _mask_risk_echoes(node, users, mode, depth)


# A value whose field is NAMED by a sibling key: {"subject_field": "user",
# "subject_value": "mwong_ops"}, {"entity_field": "user", "entity": …},
# {"field": "user", "value": …}. The value's own key says nothing, so masking
# it by content let a bare username through when no other key carried it.
_PAIR_KEYS = (("field", "value"), ("entity_field", "entity"), ("signature_field", "signature"))


def _mask_named_pairs(node: dict, mode: str) -> None:
    pairs = list(_PAIR_KEYS)
    for k in node:
        if isinstance(k, str) and k.endswith("_field"):
            pairs.append((k, k[:-len("_field")] + "_value"))
    for fk, vk in pairs:
        field, val = node.get(fk), node.get(vk)
        if not (isinstance(field, str) and field and isinstance(val, str) and val):
            continue
        if "*" in val or "#" in val or "REDACTED]" in val:
            continue  # already masked by its own key or content
        if "," in field:
            continue  # a group_by list: the value is `f=v | g=w` text, masked by content
        node[vk] = _mask_value(field, val, mode)


# --- ES risk-based alerting -----------------------------------------------------
# A risk notable / index=risk row names its object in risk_object (also
# normalized_risk_object, all_risk_objects, ES 8.7's risk_object_<type>; ES 8
# findings: entity) and says in risk_object_type (entity_type) whether that is
# a user, a system or other. The field names say nothing about a person, so:
#  * by name alone (SPL text incl. `IN (…)` and wildcards, a result column, a
#    field sample) the values are masked strictly (_mask_unknown): the type
#    isn't known there, fail closed;
#  * in a doc / row that carries the type: user -> masked as a user, system ->
#    by content, anything else stays strict. A multivalue type with any `user`
#    is user. all_risk_objects has no per-value type: a value is relaxed only
#    when it is one of the same doc's system objects;
#  * every value masked that way is masked wherever else the document holds it
#    (_risk_document). With a vault: where other strings quote or assign it,
#    then the known-value pass (whole words, restorable). Without one nothing
#    is restored, so every whole-word occurrence, nested included — prose
#    (`risk_message: "j.chen had 50 failed logins"`) too.
# Only these names carry the risk object itself (also under a data-model
# prefix: All_Risk.risk_object). ES asset / identity enrichment adds
# risk_object_priority / _bunit / _category / _owner … — attributes, not the
# identity: masked by their own names (an owner is a user), never as one.
_RISK_NAME_KEYS = frozenset({"risk_object", "normalized_risk_object", "all_risk_objects"})
_RISK_TYPED_KEYS = {"risk_object_user": "user", "risk_object_system": "system"}   # ES 8.7
_RISK_VALUE_KEYS = _RISK_NAME_KEYS | frozenset(_RISK_TYPED_KEYS)
_RISK_TYPE_KEY = {"risk_object": "risk_object_type", "normalized_risk_object": "risk_object_type",
                  "all_risk_objects": "risk_object_type", "entity": "entity_type"}
_RISK_PROTECTED = frozenset({"risk_object_type", "entity_type"})
# The values a type key holds. Only these are left alone as types: anything
# else under risk_object_type is data like any other value (fail closed).
_RISK_TYPE_WORDS = frozenset({"user", "system", "other"})
_RISK_KEY_RE = r"(?:normalized_risk_object|all_risk_objects|risk_object(?:_user|_system)?)(?![\w])"
# .safe: system objects of the docs being walked; .doc: per-document state
# (masked real -> mask, the masks minted) while a top-level call runs.
_RISK_LOCAL = threading.local()


def _risk_name(key) -> str:
    """`All_Risk.risk_object` -> `risk_object` (lower case)."""
    return key.rsplit(".", 1)[-1].lower() if isinstance(key, str) else ""


def _is_risk_key(path) -> bool:
    name = _risk_name(path)
    return name in _RISK_NAME_KEYS or name == "risk_object_user"


_OWN_FIELD_KEYS = frozenset({"field", "subject_field", "entity_field", "signature_field"})


def _names_a_field(key, node) -> bool:
    """A key whose value is a field NAME: ours (subject_field, entity_field …),
    or an `x_field` next to its `x_value`. A log's own `custom_field` is data."""
    name = _risk_name(key)
    return name in _OWN_FIELD_KEYS or (name.endswith("_field") and isinstance(node, dict)
                                       and key[:-len("_field")] + "_value" in node)


def _risk_skip_key(key, node=None) -> bool:
    """Keys whose values the document-wide passes leave alone: the type keys,
    field-name keys, and the risk object fields (masked in place already)."""
    name = _risk_name(key)
    if name in _RISK_PROTECTED:
        v = node.get(key) if isinstance(node, dict) else None
        return not isinstance(v, str) or v.strip().lower() in _RISK_TYPE_WORDS
    return name in _RISK_VALUE_KEYS or name == "entity" or _names_a_field(key, node)


def _type_word_at(m) -> bool:
    """The match is a type word right after `risk_object_type=` / `entity_type==\"`."""
    return (m.group(0).lower() in _RISK_TYPE_WORDS
            and bool(_RISK_TYPE_BEFORE.search(m.string[max(0, m.start() - 40):m.start()])))


class _RiskDoc:
    """One top-level masking call: what it masked as a risk object, so the rest
    of the document gets the same mask (and a mask is never masked again)."""

    def __enter__(self):
        self.outer = getattr(_RISK_LOCAL, "doc", None)
        if self.outer is None:
            _RISK_LOCAL.doc = {"users": {}, "minted": set()}
        return _RISK_LOCAL.doc

    def __exit__(self, *exc):
        if self.outer is None:
            _RISK_LOCAL.doc = None


def _risk_masked(real, masked) -> None:
    doc = getattr(_RISK_LOCAL, "doc", None)
    if doc is not None and isinstance(real, str) and real.strip() and isinstance(masked, str) and masked != real:
        doc["users"][real] = masked
        doc["minted"].add(masked)


def _is_placeholder(v: str) -> bool:
    """Already masked: one of the vault's placeholders, or (no vault) a mask
    this document's masking minted. Never judged by shape or by `*` / `#` — a
    real `svc#ops` or `ab***c` is a name."""
    vault = _active()
    if vault is not None:
        return v in vault._rev
    doc = getattr(_RISK_LOCAL, "doc", None)
    return doc is not None and v in doc["minted"]


def _risk_type(v) -> str:
    vals = v if isinstance(v, list) else [v]
    kinds = {x.strip().lower() for x in vals if isinstance(x, str) and x.strip()}
    if "user" in kinds:
        return "user"
    return "system" if kinds == {"system"} else "unknown"


def _risk_kinds(node: dict) -> dict:
    """Risk value key -> user / system / unknown for one doc / row. `entity` is
    a risk object only next to entity_type; risk_object_user / _system say
    their own type; a data-model prefix pairs with the same prefix's type."""
    out = {}
    for k in node:
        name = _risk_name(k)
        if name in _RISK_TYPED_KEYS:
            out[k] = _RISK_TYPED_KEYS[name]
        elif name in _RISK_TYPE_KEY:
            t = k[:len(k) - len(name)] + _RISK_TYPE_KEY[name]
            if name != "entity" or t in node:
                out[k] = _risk_type(node.get(t))
    return out


def _risk_system_values(node: dict, kinds: dict) -> frozenset:
    out = set()
    for k, kd in kinds.items():
        if kd == "system" and _risk_name(k) != "all_risk_objects":
            v = node.get(k)
            out |= {x.strip().lower() for x in (v if isinstance(v, list) else [v]) if isinstance(x, str) and x.strip()}
    return frozenset(out)


def _mask_risk(key: str, kind: str, value, mode: str, system_vals=frozenset()):
    if isinstance(value, list):
        return [_mask_risk(key, kind, x, mode, system_vals) for x in value]
    if not isinstance(value, str) or not value or _is_placeholder(value):
        return value
    if ((kind == "system" and _risk_name(key) != "all_risk_objects")
            or (kind != "user" and value.strip().lower() in system_vals)):
        return _mask_by_content(value, mode)
    out = _mask_user(value, mode) if kind == "user" else _mask_unknown(value, mode)
    _risk_masked(value, out)
    return out


def _mask_risk_lit(val: str, mode: str) -> str:
    """One SPL literal under a risk key: quotes kept, a wildcard kept around
    the masked part (`"j.chen*"`). Left alone: an existing placeholder, a bare
    wildcard, a dashboard token, a system object of the doc being walked."""
    q = '\\"' if val.startswith('\\"') else (val[0] if val[:1] in ("'", '"') else "")
    inner = val[len(q):len(val) - len(q)] if q else val
    safe = getattr(_RISK_LOCAL, "safe", ())
    if (not inner.strip() or _is_placeholder(inner) or (inner.startswith("$") and inner.endswith("$"))
            or inner.strip().lower() in safe):
        return val
    parts = []
    for piece in re.split(r"(\*+)", inner):
        if piece and not piece.startswith("*") and piece.strip().lower() not in safe:
            masked = _mask_unknown(piece, mode)
            _risk_masked(piece, masked)
            piece = masked
        parts.append(piece)
    return q + "".join(parts) + q


# `risk_object="x"` / `All_Risk.normalized_risk_object=x` / `risk_object IN (a, "b")`.
_RISK_PAIR = re.compile(r"""(?<![\w.$-])(\\?["']|)((?:[A-Za-z0-9_]+\.)*""" + _RISK_KEY_RE + r""")\1"""
                        r"""([ \t]*(?:[!=]?=|:)[ \t]*)"""
                        r"""(\\"(?:(?!\\").)*\\"|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s|()\[\]",=']+)""", re.I)
_RISK_IN = re.compile(r"""(?<![\w.$-])((?:[A-Za-z0-9_]+\.)*""" + _RISK_KEY_RE + r""")(\s+IN\s*\()([^()]*)(\))""",
                      re.I)


def _mask_risk_text(out: str, mode: str) -> str:
    out = _RISK_IN.sub(lambda m: m.group(1) + m.group(2) + re.sub(
        r'"(?:[^"\\]|\\.)*"|[^\s,()"]+', lambda i: _mask_risk_lit(i.group(0), mode), m.group(3)) + m.group(4), out)
    return _RISK_PAIR.sub(lambda m: m.group(1) + m.group(2) + m.group(1) + m.group(3)
                          + _mask_risk_lit(m.group(4), mode), out)


def _mask_risk_echoes(node: dict, users: dict, mode: str, depth: int) -> None:
    """(Vault) a masked risk object quoted (`"j.chen"`, `\"j.chen*\"`) or
    assigned (`f=j.chen`) in the doc's other strings, nested ones too -> the
    same mask; the known-value pass takes the rest. Not the type keys,
    `*_field` names or the risk fields themselves. Another spelling (`MWONG`
    for `mwong`) gets its own placeholder, so it restores as written."""
    alts = "|".join(re.escape(r) for r in sorted({u.lower() for u in users}, key=len, reverse=True))
    quoted = re.compile(r"""(?:(?<=["'])|(?<=["']\*))(""" + alts + r""")(?=\**\\?["'])""", re.I)
    assigned = re.compile(r"""(?<![\w.$-])([A-Za-z_][\w.]*)([ \t]*(?:[!=]?=|:)[ \t]*)(""" + alts
                          + r""")(?![\w.@#-])""", re.I)
    def one(real):
        return users.get(real) or _mask_user(real, mode)

    def text(x):
        x = quoted.sub(lambda m: m.group(0) if _type_word_at(m) else one(m.group(1)), x)
        return assigned.sub(lambda m: m.group(0) if m.group(1).lower() in _RISK_PROTECTED
                            else m.group(1) + m.group(2) + one(m.group(3)), x)
    _risk_rewrite(node, text, depth)


def _risk_rewrite(obj, text, depth: int = 0):
    """Apply ``text`` to every string of a doc, nested included, but not under
    the type keys, `*_field` names or the risk fields (already masked)."""
    if isinstance(obj, str):
        return text(obj)
    if depth >= _MAX_MASK_DEPTH:
        return obj
    if isinstance(obj, list):
        obj[:] = [_risk_rewrite(x, text, depth + 1) for x in obj]
    elif isinstance(obj, dict):
        for k in list(obj):
            if not _risk_skip_key(k, obj):
                obj[k] = _risk_rewrite(obj[k], text, depth + 1)
    return obj


def _risk_document(obj, mode: str):
    """(No vault) every whole-word occurrence of a value this document masked
    as a risk object -> its mask, a wildcard next to it allowed. Over-masking
    is safe here: nothing is restored. With a vault the known-value pass does
    this (restorably)."""
    doc = getattr(_RISK_LOCAL, "doc", None)
    if _active() is not None or not doc or not doc["users"] or mode == MODE_AIRGAPPED:
        return obj
    users = doc["users"]
    lower = {}
    for real, masked in users.items():
        lower.setdefault(real.lower(), masked)
    alts = "|".join(re.escape(r) for r in sorted(lower, key=len, reverse=True))
    rx = re.compile(r"(?<![A-Za-z0-9_.@#-])(?:" + alts + r")(?![A-Za-z0-9_@#-])", re.I)

    minted = doc["minted"]

    def one(m):
        if _type_word_at(m):
            return m.group(0)  # `risk_object_type="user"` names a type, not the user `user`
        if any(m.string.startswith(mk, m.start()) for mk in minted):
            return m.group(0)  # the start of a mask already made here (`a*`)
        return users.get(m.group(0)) or _mask_user(m.group(0), mode)

    def text(x):
        return rx.sub(one, x)
    return _risk_rewrite(obj, text)


_RISK_TYPE_BEFORE = re.compile(r"""(?:risk_object_type|entity_type)[ \t]*[!=]?=[ \t]*\\?["']?$""", re.I)


def _mask_in_list(path: str, item: Any, mode: str, depth: int = 0) -> Any:
    if depth >= _MAX_MASK_DEPTH:
        return "[REDACTED]" if isinstance(item, (dict, list)) else _mask_value(path, item, mode)
    if isinstance(item, dict):
        _walk(item, path, mode, depth + 1)
        return item
    if isinstance(item, list):
        return [_mask_in_list(path, x, mode, depth + 1) for x in item]
    return _mask_value(path, item, mode)


def _mask_value(path: str, value: Any, mode: str) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str) and _is_risk_key(path):
        if _is_placeholder(value):
            return value
        out = _mask_unknown(value, mode)  # type unknown here
        _risk_masked(value, out)
        return out
    if not isinstance(value, str):
        for pattern, category in _FIELD_PATTERNS:
            if category in _NUMERIC_REDACT_CATEGORIES and pattern.search(path):
                return "[REDACTED]"
        return value
    for pattern, category in _FIELD_PATTERNS:
        if pattern.search(path):
            return _mask_by_category(category, value, mode)
    return _mask_by_content(value, mode)


def _mask_by_category(category: str, value: str, mode: str) -> str:
    if category == "ip":
        return _mask_ip(value, mode)
    if category == "email":
        return _mask_email(value, mode)
    if category == "user":
        return _mask_user(value, mode)
    if category in ("auth", "cookie", "secret", "card", "national_id"):
        return "[REDACTED]"
    if category == "phone":
        return _mask_phone(value, mode)
    return value


def _mask_by_content(value: str, mode: str) -> str:
    out = _mask_risk_text(value, mode)
    out = _VALUE_PATTERNS["saas_key"].sub("[KEY_REDACTED]", out)
    out = _VALUE_PATTERNS["jwt"].sub("[JWT_REDACTED]", out)
    out = _VALUE_PATTERNS["auth_header"].sub(_redact_auth, out)
    out = _redact_cli_and_urls(out, mode)
    # High-severity PII: redact in both cloud and private modes (only airgapped,
    # handled by the early return in callers, keeps it raw).
    out = _VALUE_PATTERNS["credit_card"].sub("[CARD_REDACTED]", out)
    out = _VALUE_PATTERNS["ssn"].sub("[SSN_REDACTED]", out)
    out = _VALUE_PATTERNS["long_hex"].sub("[HEX_REDACTED]", out)
    # A match right after `*` is the tail of an existing mask (`j***n@corp.com`
    # matches as `n@corp.com`); masking it again would mangle the placeholder.
    out = _VALUE_PATTERNS["email"].sub(
        lambda m: m.group(0) if m.start() and m.string[m.start() - 1] == "*" else _mask_email(m.group(0), mode), out)
    # IPs anywhere in text — `_raw`, `dest`, `url`, any field the name rules
    # don't know — in private mode too (its own /16 shape). Private used to
    # skip this, so only a field literally named like an IP was masked.
    out = _VALUE_PATTERNS["ipv6"].sub(lambda m: _ipv6(m.group(0), mode), out)
    out = _VALUE_PATTERNS["ipv4"].sub(lambda m: _ipv4(m, mode), out)
    out = _FW_IPV4.sub(lambda m: _fw_ipv4(m, mode), out)
    out = _IDN_EMAIL.sub(lambda m: _idn_email(m, mode), out)
    out = _mask_users_in_text(out, mode)
    if mode == MODE_CLOUD:
        out = _VALUE_PATTERNS["cn_phone"].sub("[PHONE_REDACTED]", out)
    return out


def _ipv6(cand: str, mode: str) -> str:
    """An IPv6 candidate; one trailing `:` (not `::`) is a separator after the
    address (`2001:db8::5:/tmp`), not part of it."""
    if cand.endswith(":") and not cand.endswith("::"):
        return _mask_ip(cand[:-1], mode) + ":"
    return _mask_ip(cand, mode)


def _ipv4(m, mode: str) -> str:
    """A dotted quad, plus what's glued on: `.443` (one part <= 65535) is a
    port and the address is masked; a longer run or an OID root (`1.3.6.`,
    `2.16.`) is an OID / version and stays. A plain `1.0.0.0` is masked —
    a missed address is a leak, an over-masked version costs nothing."""
    ip, tail = m.group("ip"), m.group("tail")
    if tail:
        parts = tail.split(".")[1:]
        if len(parts) > 1 or ip.startswith(("1.3.6.", "2.16.")) or int(parts[0]) > 65535:
            return m.group(0)
    return _mask_ip(ip, mode) + tail


def _redact_auth(m) -> str:
    """After `Authorization:` any 8+ char credential is redacted; elsewhere
    (`token_type=bearer`, "bearer bonds") only a token-looking run: 8+ chars
    with a digit or a token separator, not a plain word."""
    tok, ctx = m.group("tok"), m.group("ctx")
    if ctx:
        return ctx + "[AUTH_REDACTED]" if len(tok) >= 8 else m.group(0)
    if len(tok) >= 8 and re.search(r"[\d+/._~=-]", tok):
        return "[AUTH_REDACTED]"
    return m.group(0)


# `password=hunter2`, `"api_key": "abc"`, `X-Api-Key: abc`, `--password=x`,
# `?token=x&`, `password%3Dx`, `Authorization: Basic dXNlcg==` inside free text:
# the field rules only see real JSON keys, and a short password matches no
# value pattern. Redacted, never vaulted — a secret is not restorable. Only a
# credential key can match, so a pair like `url=…?password=x` or
# `connstr=…;Password=x;` can't swallow the secret inside it, and
# `password_policy=` / `token_type=` / `pwdLastSet=` aren't keys here.
_PAIR_NAMES = _SECRET_NAMES.replace("[._]?", "[._-]?").replace("_?", "[_-]?")
_SECRET_PAIR = re.compile(
    r"""(?<![\w.$])(\\?["']|)((?:(?:[A-Za-z0-9]+[._-])*(?:""" + _PAIR_NAMES +
    r"""|(?:proxy[-_])?authorization|cookie)|auth)(?![\w-]))\1([ \t]*[:=](?:[ \t]*\r?\n)?[ \t]*|%3[Dd])"""
    r"""((?:(?:bearer|basic|digest|token)[ \t]+)?)(\\"(?:(?!\\").)*\\"|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'"""
    r"""|""" + r"""(?:(?:[^\s&;"'\\|\x80-\U0010ffff]|[;&](?![A-Za-z_][\w.-]*=|\s|$))+|[^\s|\x00-\x7f]+)"""
    # Fail closed: a bare secret also takes the words after it (`Password=last
    # one with space`) until the next `key=` / `key:`, a `-flag`, a `|`, or
    # the line end. Trailing prose may be over-redacted; a secret's tail never
    # leaks.
    r"""(?:[ \t]+(?![A-Za-z_][\w.-]*[ \t]*[=:]|-|\|)"""
    r"""(?:(?:[^\s&;"'\\|\x80-\U0010ffff]|[;&](?![A-Za-z_][\w.-]*=|\s|$))+|[^\s|\x00-\x7f]+))*)""", re.I | re.ASCII)
# The separator may end its line (`password:` then the value on the next one).
# A bare value runs through `;` / `&` (`ab;cd` is one password) unless what
# follows is the next `key=` (`Password=x;Database=y`, `?token=x&y=1`).
_SECRET_FIELDS = [p for p, c in _FIELD_PATTERNS if c in ("auth", "cookie", "secret")]
# `token: the next step` is prose, not a token.
_PROSE = {"the", "a", "an", "is", "was", "are", "to", "of", "for", "and", "or", "not", "no", "none",
          "null", "in", "on", "at", "it", "this", "that", "expired", "invalid", "missing", "required",
          "refreshed", "revoked", "issued", "set", "unset", "empty"}


def _redact_secret_pair(m) -> str:
    kq, key, op, scheme, val = m.groups()
    if val.startswith("[") or "REDACTED]" in val or (":" in op and val.split()[0].lower() in _PROSE):
        return m.group(0)  # `[AUTH_REDACTED]` etc. already, or prose
    if key == "PWD" and val.startswith("/") and not (m.start() and m.string[m.start() - 1] in "?&;"):
        return m.group(0)  # sudo / env `PWD=/root`: the working directory, not a password
    q = '\\"' if val.startswith('\\"') else (val[0] if val[0] in "\"'" else "")
    return f"{kq}{key}{kq}{op}{scheme}{q}[REDACTED]{q}"


_VAL = r"""("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s"']+)"""
# `--password x` / `-token x` (the `=` form is a _SECRET_PAIR).
_CLI_SECRET = re.compile(r"(?<!\S)(--?" + _PAIR_NAMES + r")([ \t]+)(?!-)" + _VAL, re.I | re.ASCII)
# mysql / mysqldump / mariadb `-pX` / `-p X` (elsewhere `-p 8080` is a port).
_MYSQL_P = re.compile(r"(\b(?:mysql(?:dump|admin)?|mariadb)\b[^\r\n|;]*?[ \t]-p)()(?!-)(\S+)", re.ASCII)
# Joined `-pX` only: `-p mydb` (with a space) is the password PROMPT plus the
# database name.
# curl `-u user:pass` / `--user=user:pass`.
_CURL_U = re.compile(r"(\bcurl\b[^\r\n|;]*?[ \t](?:-u|--user)(?:[ \t]*=[ \t]*|[ \t]*))([\"']?)([^\s:\"']*):([^\s\"']+)\2",
                     re.ASCII)
# `scheme://user:pass@host`.
_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^\s/:@\"'<>]+):([^\s/@\"'<>]+)@", re.ASCII)


# Inside a `;`-separated connection string a secret runs to the next `;`
# (`Pwd=p@ss word;`), or is `{…}` (ODBC, may hold `;`) or `"…"`. Applies after
# a `;`, or at the start when a `;` ends the value.
_CONN_SECRET_VAL = r"""(\{[^}\r\n]*\}|"(?:[^"\r\n]|"")*"|[^;\r\n]+)"""
_CONN_SECRET = re.compile(
    r"""((?<=;)[ \t]*(?:""" + _PAIR_NAMES + r""")[ \t]*=[ \t]*)""" + _CONN_SECRET_VAL
    + r"""|(^[ \t]*(?:""" + _PAIR_NAMES + r""")[ \t]*=[ \t]*)""" + _CONN_SECRET_VAL + r"""(?=;[ \t]*[A-Za-z][A-Za-z0-9_ ]*=)""",
    re.I | re.M | re.ASCII)


def _conn_secret(m) -> str:
    head, val = (m.group(1), m.group(2)) if m.group(1) is not None else (m.group(3), m.group(4))
    if head[:1] in " \t" and head.strip().startswith("PWD") and val.startswith("/"):
        return m.group(0)  # sudo `… ; PWD=/root ; …`: a directory (see _redact_secret_pair)
    if val.startswith("{"):
        return head + "{[REDACTED]}"
    if val.startswith('"'):
        return head + '"[REDACTED]"'
    return head + "[REDACTED]"


def _redact_cli_and_urls(out: str, mode: str) -> str:
    out = _CONN_SECRET.sub(_conn_secret, out)
    out = _SECRET_PAIR.sub(_redact_secret_pair, out)
    out = _CLI_SECRET.sub(lambda m: m.group(1) + m.group(2) + "[REDACTED]", out)
    out = _MYSQL_P.sub(lambda m: m.group(1) + m.group(2) + "[REDACTED]", out)
    out = _CURL_U.sub(lambda m: f"{m.group(1)}{m.group(2)}{_user_text(m.group(3), mode)}:[REDACTED]{m.group(2)}", out)
    return _URL_USERINFO.sub(lambda m: f"{m.group(1)}{_user_text(m.group(2), mode)}:[REDACTED]@", out)


# Usernames written as text, where the field rules (real JSON keys) can't see
# them and a bare name matches no value pattern:
#   `user=j.chen`, `src_user!="j chen"`, `"TargetUserName":"x"` (JSON inside a
#   string), `user:jchen`, `Account_Name='x'` ............................ _USER_PAIR
#   Windows text events `Account Name:   jchen` ........................... _WIN_ACCOUNT
#   XmlWinEventLog `<Data Name='TargetUserName'>jchen</Data>` ............ _XML_DATA
#   `CORP\jchen` anywhere ................................................ _DOMAIN_USER
# Name characters: Latin (ASCII + accented: josé, müller_ü, jürgen.weiß) and,
# as a separate run, any other script (张三, иван). A bare value is one run,
# optionally after `DOMAIN\`, so `user=jchen登录` stops before the CJK text
# while `user=CORP\jchen` keeps the user part with its domain.
_LATIN = r"A-Za-z0-9_.$\-\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F\u1E00-\u1EFF"
_OTHER = (r"[^\s\x00-\x7f\u00C0-\u024F\u1E00-\u1EFF\u3000-\u303F\uFF01-\uFF0F\uFF1A-\uFF20"
          r"\uFF3B-\uFF40\uFF5B-\uFF65]")
# Letters/digits of Latin script (no separators) — a run's building block.
_LATIN_W = r"A-Za-z0-9$À-ÖØ-öø-ɏḀ-ỿ"
# One name: runs of Latin or of another script joined by `._-` (`j.chen`,
# `Ivan_Петров`, `张三.li`), so mixed-script names stay whole, while
# `jchen登录` (scripts touching with no separator) stops at the switch.
_NAME_CORE = r"[._-]*(?:[" + _LATIN_W + r"]+|" + _OTHER + r"+)(?:[._-]+(?:[" + _LATIN_W + r"]+|" + _OTHER + r"+))*"
_NAME = r"(?:[" + _LATIN + r"]+\\+)?" + _NAME_CORE
# Only a user key may start a match (as in _SECRET_PAIR), so `msg=user=x`,
# `url=…?user=x&`, `sshd: user:x` reach the `user` pair instead of being
# swallowed by the key before it.
# (`userid=` / `User ID=` are handled by the connection-string / kv user-id
# patterns in _PROSE_USERS, which also take a Title-case full name.)
_USER_KEYS = (r"(?:(?:[A-Za-z0-9]+[._-])*(?:[a-z]*user(?:[._-]?name)?|login|account(?:[._-]?name)?|owner|acct"
              r"|sam[._-]?account[._-]?name|actor|principal(?:[._-]?name)?|initiator))(?![\w-])")
_USER_PAIR = re.compile(r"""(?<![\w.$-])(\\?["']|)(""" + _USER_KEYS + r""")\1([ \t]*(?:[!=]?=|:|\uFF1A)[ \t]*)"""
                        r"""(\\"(?:(?!\\").)*\\"|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|""" + _NAME + ")",
                        re.I | re.ASCII)
# A bare value is one ASCII run or one non-ASCII run (`user=张三`), so
# `user=jchen登录` stops before the CJK text instead of taking it along.
_WIN_ACCOUNT = re.compile(r"\b((?:(?:Target|Subject|New|Old)[ \t]+)?(?:(?:Account|User)[ \t]?Name|Security[ \t]ID)[ \t]*:[ \t]*)"
                          r"((?:NT AUTHORITY\\)?(?:NETWORK SERVICE|LOCAL SERVICE|LOCAL SYSTEM|ANONYMOUS LOGON)"
                          # A display name (`José García`): to the end of the line, but not
                          # into the next `Label:` on the same line (tab or space separated).
                          r"|(?:(?![ \t]+[A-Za-z][A-Za-z ]{0,30}:(?:[ \t]|$))[^\r\n,;])+)",
                          re.I | re.ASCII)
_XML_DATA = re.compile(r"""(<Data\s+Name\s*=\s*\\?["']([^"'\\]+)\\?["'][^>]*>)([^<]+)(</Data>)""", re.I)
# NetBIOS domain (upper case, as logs print it) + user, not inside a path:
# `HKLM\SOFTWARE\x` and `C:\Users\x` don't match (a `\` follows or precedes).
_DOMAIN_USER = re.compile(r"(?<![A-Za-z0-9_\\.$-])([A-Za-z][A-Za-z0-9_-]{0,14})\\"
                          r"((?=[^._-])" + _NAME_CORE + r")"
                          # Not cut short inside a longer run: `CORP\jc***n#1` must not
                          # backtrack to mask just `j`.
                          r"(?![\\*#._-])(?:(?<=[" + _LATIN_W + r"])(?![" + _LATIN_W + r"])|(?<="
                          + _OTHER + r")(?!" + _OTHER + r"))", re.ASCII)
# `where user!=src_user`: a value that IS one of these is a field, not a name.
# An exact list — `testuser`, `svc_backup_user` are real accounts.
_SPL_USER_FIELDS = {
    "user", "src_user", "dest_user", "user_name", "username", "src_user_name", "dest_user_name",
    "account", "account_name", "login", "owner", "acct", "targetusername", "subjectusername",
    "samaccountname", "src", "dest", "src_ip", "dest_ip", "host", "_raw",
    "userid", "user_id", "actor", "principal", "principalname", "principal_name", "initiator",
}
# Registry roots, NT pseudo-domains, and directories a relative path starts
# with — `logs\app.log` is a path, not DOMAIN\user.
_NOT_DOMAINS = {"hklm", "hkcu", "hku", "hkcr", "hkcc", "authority", "builtin", "service", "windows",
                "system32", "syswow64", "programdata", "users", "temp", "tmp", "appdata", "logs", "log",
                "etc", "bin", "lib", "src", "documents", "desktop", "downloads"}
# `C:\Users\jchen\…`, `/home/jchen/…`, `/Users/jchen` (macOS): the profile
# directory is the account name. Other UNC / path segments are out of scope.
_PROFILE_DIR = re.compile(r"""((?:^|[\\/])(?:Users|home)[\\/])([^\\/\s"'<>|:*?#]+)""", re.I)
_FILE_EXT = re.compile(r"\.(?:exe|dll|sys|log|txt|bat|cmd|ps1|vbs|js|ini|xml|json|cfg|conf|tmp|dat|lnk|msi|zip)$", re.I)
_USER_FIELD = next(p for p, c in _FIELD_PATTERNS if c == "user")
# Values under a user-ish key that name a state or a built-in, not a person
# (`login=failed`, `account=disabled`, `owner=nobody`, `Account Name: -`).
_NOT_USERS = {
    "-", "failed", "failure", "fail", "success", "successful", "succeeded", "ok", "true", "false",
    "yes", "no", "none", "null", "nil", "n/a", "na", "unknown", "nobody", "disabled", "enabled",
    "locked", "unlocked", "expired", "active", "inactive", "denied", "allowed", "invalid", "valid",
    "system", "local service", "network service", "anonymous logon",
    "me", "you", "him", "her", "them", "us",  # su `(to me)`
}


def _user_text(val: str, mode: str) -> str:
    """Mask a username found in text; `DOMAIN\\user` keeps the domain. Left
    alone: masks / placeholders / Splunk wildcards (`*`, `#`), dashboard tokens
    (`$x$`), a field name (`where user!=src_user`) and state words."""
    if (not val or "*" in val or "#" in val or (val.startswith("$") and val.endswith("$"))
            or val.lower() in _NOT_USERS or val.lower() in _SPL_USER_FIELDS):
        return val
    # `CORP\jchen`, not an escaped quote (`j\"chen7` is one value).
    dom = re.match(r"""^([A-Za-z][A-Za-z0-9_-]{0,14}\\+)([^\\"'][^\\]*)$""", val)
    if dom:
        return dom.group(1) + _user_text(dom.group(2), mode)
    return _mask_user(val, mode)


_CUT_RUN = re.compile(r"[._-]*[(*#]")


def _mask_user_pair(m, mode: str) -> str:
    kq, key, op, val = m.groups()
    if not _USER_FIELD.search(key):
        return m.group(0)
    q = '\\"' if val.startswith('\\"') else (val[0] if val[0] in "\"'" else "")
    if not q and _CUT_RUN.match(m.string, m.end()):
        # `eval user=coalesce(...)`: a function; `user=a*` / `j.***n#1`: a
        # wildcard, a mask or a placeholder the run stopped inside.
        return m.group(0)
    inner = val[len(q):-len(q)] if q else val
    return f"{kq}{key}{kq}{op}{q}{_user_text(inner, mode)}{q}"


def _in_path(m) -> bool:
    """`DOMAIN\\user` that is really two segments of a path with a space in it:
    `C:\\Program Files\\Microsoft Office\\…` matched `Files\\Microsoft` (ent rc4,
    private). True only when the word right before the match (back to the
    previous whitespace) holds a path separator but doesn't end in one — the
    path continues across a space (`C:\\Program` + ` Files\\Microsoft`). A path
    earlier in the line (`copied C:\\temp\\x.txt by CORP\\jchen`) doesn't count."""
    before = m.string[:m.start()]
    if not before or not before[-1].isspace():
        return False
    word = before.rstrip().rsplit(None, 1)[-1] if before.strip() else ""
    return ("\\" in word or "/" in word) and word[-1] not in "\\/"


def _mask_users_in_text(out: str, mode: str) -> str:
    out = _USER_PAIR.sub(lambda m: _mask_user_pair(m, mode), out)
    out = _WIN_ACCOUNT.sub(lambda m: m.group(1) + _user_text(m.group(2).rstrip(), mode)
                           + m.group(2)[len(m.group(2).rstrip()):], out)

    def xml(m):
        name, val = m.group(2), m.group(3)
        if any(p.search(name) for p in _SECRET_FIELDS):
            val = "[REDACTED]"
        elif _USER_FIELD.search(name):
            val = _user_text(val.strip(), mode)
        return m.group(1) + val + m.group(4)
    out = _XML_DATA.sub(xml, out)
    out = _DOMAIN_USER.sub(lambda m: m.group(0) if m.group(1).lower() in _NOT_DOMAINS or _FILE_EXT.search(m.group(2))
                           or _in_path(m) else m.group(1) + "\\" + _user_text(m.group(2), mode), out)
    out = _PROFILE_DIR.sub(lambda m: m.group(0) if m.group(2).lower() in _SHARED_PROFILES
                           else m.group(1) + _user_text(m.group(2), mode), out)
    for rx in _PROSE_USERS:
        out = rx.sub(lambda m: _prose_user(m, mode), out)
    return out


_SHARED_PROFILES = {"public", "default", "default user", "all users", "defaultapppool"}

# Usernames that only appear in prose, with no field key: a bounded set of
# well-known log phrasings, not general "subject verb" guessing. Names that
# appear in arbitrary prose outside these stay a documented limitation.
_U = r"(?P<u>" + _NAME_CORE + r")"
_ULAT = r"(?P<u>[._-]*[" + _LATIN_W + r"]+(?:[._-]+[" + _LATIN_W + r"]+)*)"   # Latin only
_FROM_HOST = r"[ \t]+(?=[A-Za-z0-9_-]*[.:][A-Za-z0-9_.:#-]*)"
# A full name stops at a status word (`UserID=Admin Login Failed` -> Admin).
_TITLE_STOP = (r"(?!(?:Login|Logon|Logoff|Logged|Failed|Failure|Success|Succeeded|Status|Ok|OK|Error|Warning"
               r"|Denied|Allowed|Locked|Session|Server|Started|Stopped)(?![A-Za-zÀ-ÖØ-öø-ÿ'’-]))")
# John, José, García, O'Neil, O’Brien, Smith-Jones
_TITLE = "(?:[A-ZÀ-ÖØ-Þ][a-zß-öø-ÿ]+(?:['’-][A-ZÀ-ÖØ-Þ]?[a-zß-öø-ÿ]+)*|[A-ZÀ-ÖØ-Þ]['’][A-ZÀ-ÖØ-Þ][a-zß-öø-ÿ]+)"
_PROSE_USERS = [re.compile(p, re.ASCII) for p in (
    # sshd — `from` must name a host (an address, a placeholder, a dotted
    # name), so prose like "Invalid user input from client" doesn't match.
    r"\bAccepted[ \t]+\S+[ \t]+for[ \t]+" + _U + r"[ \t]+from" + _FROM_HOST,
    r"\bFailed[ \t]+\S+[ \t]+for[ \t]+(?:invalid[ \t]+user[ \t]+)?" + _U + r"[ \t]+from" + _FROM_HOST,
    r"\bInvalid[ \t]+user[ \t]+" + _U + r"[ \t]+from" + _FROM_HOST,
    r"\bsession[ \t]+(?:opened|closed)[ \t]+for[ \t]+user[ \t]+" + _U,
    r"\bpam_unix\([^)\r\n]*\):[^\r\n]*?\buser[ \t]+" + _U,
    r"\bby[ \t]+" + _U + r"\(uid=",
    # sudo / su
    r"\bsudo(?:\[\d+\])?:[ \t]+" + _U + r"[ \t]+:[ \t]+(?:TTY|PWD|USER|COMMAND)=",
    r"\(to[ \t]+" + _U + r"\)",
    r"\(to[ \t]+[^)\s]+\)[ \t]+" + _U + r"[ \t]+on\b",
    r"\bsu(?:\[\d+\])?:[^\r\n]*?\bfor[ \t]+" + _U + r"(?=[ \t.,;]|$)",
    # `jchen@10.1.2.3` (any user@address, the address already masked by now),
    # `ssh deploy@web01`, `scp f root@host:/x`, `sftp://u@host` — not an email,
    # which the email pattern took before this pass.
    r"(?<![A-Za-z0-9_.$@*#-])" + _U + r"@(?=[0-9]{1,3}\.[0-9]{1,3}\.|[0-9A-Fa-f]{1,4}:[0-9A-Fa-f:]*:|\[)",
    r"\b(?:ssh|scp|sftp|rsync|ssh-copy-id)\b[^\r\n|;]*?[ \t]" + _U + r"@(?=[A-Za-z0-9])",
    r"(?i:\b[a-z][a-z0-9+.-]*://)" + _U + r"@(?=[A-Za-z0-9\[])",
    # Chinese labels, Latin-script names: `用户j.chen在…`
    # (not an acronym: 用户ID, 账号API, UID, SID)
    r"(?:用户|账户|账号)[ \t]?(?![A-Z]{2,4}(?![A-Za-z0-9._-]))" + _ULAT,
    # service-account shapes as a whole token (not a `key=`)
    # (nor a field / setting name: "the svc_name field", nor a directory in
    # the middle of a path: `C:/svc_tools/run.exe`, `/opt/svc_x/bin`)
    r"(?<![A-Za-z0-9_.$\\/-])(?P<u>(?i:svc|sa)[_-][A-Za-z0-9_.$-]{3,})(?![A-Za-z0-9_.$-])(?![ \t]*[=:])"
    r"(?![ \t]+(?i:field|column|parameter|setting)s?\b|[ \t]?(?:字段|参数))",
    r"(?<=[\\/])(?P<u>(?i:svc|sa)[_-][A-Za-z0-9_.$-]{3,})(?![A-Za-z0-9_.$\\/-])(?![ \t]*[=:])"
    r"(?![ \t]+(?i:field|column|parameter|setting)s?\b|[ \t]?(?:字段|参数))",
    # Connection strings: `Uid=x;`, `User Id=x;`, `UserID=x` (a value up to
    # `;` or the line end; numeric uids like auditd `uid=1000` are skipped).
    # A value with spaces (`User ID=John Doe;`) only when a `;` ends it;
    # otherwise one word, so kv text (`userid=jchen src=…`, `User Id=bob
    # logged on`) masks just the name.
    r"(?:^|(?<=[;\s]))(?i:a?uid|user[ \t_]?id)[ \t]*=[ \t]*(?P<u>(?![0-9]+[ \t]*;)[^;\r\n\"'=]+?)(?=[ \t]*;)",
    # One word; a Title-case first word takes up to 3 more Title-case words
    # (`User ID=John Doe from …`, `José García`), stopping at `from` / `src=`.
    r"(?:^|(?<=[;\s]))(?i:a?uid|user[ \t_]?id)[ \t]*=[ \t]*(?P<u>" + _TITLE
    + r"(?:[ \t]+(?:(?:van|der|de|la|von|da|di|bin|al)[ \t]+)*" + _TITLE_STOP + _TITLE + r"){0,5}"
    r"(?=[\s;(,.!?]|$)|(?![0-9]+(?![^\s;()]))[^;\s\"'=()]+(?=[\s;(]|$))",
    # enriched auditd `UID="jchen" AUID="root"` (quoted)
    r"(?:^|(?<=[;\s]))(?i:a?uid|user[ \t_]?id)[ \t]*=[ \t]*\"(?P<u>(?![0-9]+\")[^\"\r\n]+)\"",
)]


_CUT_MASK = re.compile(r"[._-]*[*#]")


def _prose_user(m, mode: str) -> str:
    s, e = m.span("u")
    if _CUT_MASK.match(m.string, e) or (s and m.string[s - 1] in "*#"):
        return m.group(0)  # a mask / placeholder / wildcard the name run stopped inside
    a = m.start()
    return m.group(0)[:s - a] + _user_text(m.group("u"), mode) + m.group(0)[e - a:]


# `１０．１．２．３` (full-width digits / dot, common in Chinese text). Masked as
# the address it spells, but the placeholder restores the original characters.
_FW_IPV4 = re.compile("(?<![０-９．.0-9])[０-９]{1,3}(?:[．.][０-９]{1,3}){3}"
                      "(?![０-９．0-9]|\\.[0-9])")
# Emails with a non-ASCII local part or domain (`josé@müller.de`, `张三@例子.公司`);
# the ASCII pattern above already took every all-ASCII address.
_IDN_EMAIL = re.compile(r"(?<![\w.%+-])[\w.%+-]+@(?:[\w-]+\.)+[\w-]{2,}(?![\w-])")


def _fw_ipv4(m, mode: str) -> str:
    real = m.group(0)
    ip = real.translate(_FW_TO_ASCII)
    shape = _mask_ip(ip, mode) if _active() is None else None
    if shape is not None:
        return shape  # no vault: the lossy shape, nothing to restore
    parts = ip.split(".")
    keep = 3 if mode == MODE_CLOUD else 2
    return _shaped(".".join(parts[:keep] + ["x"] * (4 - keep)), real)


_FW_TO_ASCII = {0xFF10 + i: ord("0") + i for i in range(10)} | {0xFF0E: ord(".")}


def _idn_email(m, mode: str) -> str:
    e = m.group(0)
    if e.isascii() or (m.start() and m.string[m.start() - 1] == "*"):
        return e
    return _mask_email(e, mode)


def _mask_ip(ip: str, mode: str) -> str:
    if ":" in ip:
        return _mask_ipv6(ip, mode)
    parts = ip.split(".")
    if len(parts) != 4 or not all(p.isdigit() for p in parts):
        return ip
    if mode == MODE_CLOUD:
        return _shaped(f"{parts[0]}.{parts[1]}.{parts[2]}.x", ip)
    if mode == MODE_PRIVATE:
        return _shaped(f"{parts[0]}.{parts[1]}.x.x", ip)
    return ip


def _mask_ipv6(ip: str, mode: str) -> str:
    """IPv6 like IPv4: cloud keeps the /64 (`2001:db8:1:2::x`), private the /48
    (`2001:db8:1::x`). Not an address, `::` or `::1` -> unchanged."""
    try:
        addr = ipaddress.IPv6Address(ip.split("%", 1)[0])
    except ValueError:
        return ip
    if addr.is_unspecified or addr.is_loopback or mode not in (MODE_CLOUD, MODE_PRIVATE):
        return ip
    # `a::b`, `dead::beef`: two hex-letter groups and no digit read like SPL /
    # prose far more often than like an address.
    if not re.search(r"\d", ip) and len([g for g in ip.split(":") if g]) < 3:
        return ip
    if addr.ipv4_mapped:  # ::ffff:10.1.2.3 -> mask the IPv4 inside
        return "::ffff:" + _mask_ip(str(addr.ipv4_mapped), mode)
    groups = [g.lstrip("0") or "0" for g in addr.exploded.split(":")]
    return _shaped(":".join(groups[:4 if mode == MODE_CLOUD else 3]) + "::x", ip)


def _mask_email(email: str, mode: str) -> str:
    if "@" not in email:
        return email
    local, domain = email.rsplit("@", 1)
    domain = _DOMAIN_UNSAFE.sub("_", domain)
    if mode == MODE_CLOUD:
        return _shaped(f"***@{domain}", email)
    if mode == MODE_PRIVATE:
        if len(local) <= 2:
            return _shaped(f"{_safe(local[0])}*@{domain}", email)
        return _shaped(f"{_safe(local[0])}***{_safe(local[-1])}@{domain}", email)
    return email


def _mask_user(value: str, mode: str) -> str:
    out = _mask_user_shape(value, mode)
    doc = getattr(_RISK_LOCAL, "doc", None)
    if doc is not None and out != value:
        doc["minted"].add(out)
    return out


def _mask_user_shape(value: str, mode: str) -> str:
    if not value:
        return value  # an empty user field (alert rows carry user="") has nothing to hide
    if mode == MODE_CLOUD:
        return _shaped(_safe(value[0]) + "*" if len(value) <= 2 else _safe(value[0]) + "***" + _safe(value[-1]), value)
    if mode == MODE_PRIVATE:
        # Short names (bob, liu, wang) get the cloud shapes: keeping two
        # leading characters of a 3-4 character name would show most of it.
        if len(value) <= 4:
            return _shaped(_safe(value[0]) + "*" if len(value) <= 2 else _safe(value[0]) + "***" + _safe(value[-1]), value)
        return _shaped(_safe(value[:2]) + "***" + _safe(value[-1]), value)
    return value


# Characters a placeholder's visible part can't hold (see _SHAPE_ALT): a user
# `j chen` or `x | delete` would otherwise mint `j ***n#1`, which no later
# pass recognises as a placeholder, so it could never be restored.
_SHAPE_UNSAFE = re.compile(r"""[\s"'=(),|\[\]\\/:;*#@<>]""")
_DOMAIN_UNSAFE = re.compile(r"[^\w.-]")


def _safe(part: str) -> str:
    return _SHAPE_UNSAFE.sub("_", part)


def _shaped(shape: str, real: str) -> str:
    """The lossy mask, numbered per real value while a request vault is active."""
    v = _active()
    return v.token(shape, real) if v is not None else shape


def _mask_phone(value: str, mode: str) -> str:
    if mode == MODE_AIRGAPPED:
        return value
    if len(value) >= 7:
        return value[:3] + "****" + value[-4:]
    return "[PHONE_REDACTED]"


# --- reversible placeholders (see module docstring) ---------------------------

# A placeholder is recognised only as a whole word, so `10.10.20.x#1` never
# matches inside `10.10.20.x#12` and `j***n#1` never inside `aj***n#1`.
_TOKEN_LEFT = r"(?<![A-Za-z0-9_.*@#-])"   # ASCII: a placeholder glued to CJK text still counts
_TOKEN_RIGHT = r"(?![A-Za-z0-9_*@#])"
# A NUMBERED placeholder may be followed by `@` (`ssh j***n#1@10.1.2.x#2`): the
# number already ends it. A bare shape may not (`j***n` in `j***n@corp.com#1`
# is the start of an email placeholder).
_TOKEN_RIGHT_NUM = r"(?![A-Za-z0-9_*#])"
# An IP placeholder may follow `@` (`ssh jchen@10.1.2.x#1`, URL userinfo
# `https://svc:…@10.20.30.x#2/`); a user / email one may not (`x@j***n#1` is
# the tail of an email-like string, not a placeholder).
_IP_LEFT = r"(?<![A-Za-z0-9_.*#-])"
_IP_SHAPE = r"\d{1,3}\.\d{1,3}\.(?:\d{1,3}\.x|x\.x)|[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,3}::x"
_IP_TOKEN = re.compile(r"(?:" + _IP_SHAPE + r")#\d+")
_PLAIN_NAME = re.compile(r"[A-Za-z0-9._-]+")
# unmask_spl: a value position — right of a comparison, or inside `IN (…)`.
_SPL_VALUE_POS = re.compile(r"(?:[=<>]|\bLIKE)$", re.I)
_SPL_IN_POS = re.compile(r"\bIN\s*\([^()]*$", re.I)
# Aggregations take a field name (`stats dc(user)`); any other function's
# argument (`match(user, x)`, `like`, `cidrmatch`, `if`, `coalesce` …) is
# treated as a value, so a restored name there is a string literal.
_SPL_AGG = re.compile(r"(?:count|c|dc|distinct_count|estdc(?:_error)?|values|list|sum|sumsq|avg|mean|min|max|"
                      r"first|last|earliest|latest|earliest_time|latest_time|mode|median|stdev|stdevp|var|varp|"
                      r"range|rate|per_second|per_minute|per_hour|per_day|"
                      r"(?:exact|upper)?perc\d*|p\d+)", re.I)


def _in_value_function(spl: str, quoted: list, pos: int) -> bool:
    """`pos` sits inside an unclosed `fn(` whose fn isn't an aggregation."""
    depth = 0
    for i in range(pos - 1, max(-1, pos - 2000), -1):
        if quoted[i] or spl[i] == '"':
            continue
        if spl[i] == ")":
            depth += 1
        elif spl[i] == "(":
            if depth:
                depth -= 1
                continue
            fn = re.search(r"([A-Za-z_]\w*)\s*$", spl[max(0, i - 64):i])
            return bool(fn) and not _SPL_AGG.fullmatch(fn.group(1))
    return False


_SPL_KEYWORDS = frozenset({"AND", "OR", "NOT", "XOR", "IN", "BY", "AS", "OVER", "WHERE", "OUTPUT", "OUTPUTNEW"})
# What a restored IP may consist of to be inserted unquoted (unmask_spl).
_IP_CHARS = re.compile("[0-9A-Fa-f.:０-９．]+")   # no [ ]: in SPL they open a subsearch
# A run of the characters a known value's match can't be bordered by (see
# Vault.mask_known): every match starts at the start of one.
_RUN = re.compile(r"[A-Za-z0-9_.@*#-]+")
# Anything shaped like a placeholder (`10.10.20.x#3`, `10.10.x.x#1`,
# `2001:db8:1:2::x#1`, `j***n#2`, `jc***n#1`, `***@corp.com#1`,
# `j***n@corp.com#1`), whichever run minted it. `shape` is the lossy part.
# Each alternative carries its own left boundary (see _IP_LEFT).
_SHAPE_ALT = (r"(?P<shape>" + _IP_LEFT + r"(?:" + _IP_SHAPE + r")"
              r"|" + _TOKEN_LEFT + r"[^\s\"'=(),|\[\]\\/:;*#@<>]{0,2}\*{1,3}[^\s\"'=(),|\[\]\\/:;*#@<>]?(?:@[\w.-]+)?)")
_ANY_TOKEN = re.compile(_SHAPE_ALT + r"#\d+" + _TOKEN_RIGHT_NUM)
# The same shapes with the run number dropped or mangled away (`j***n` where the
# model was given `j.***n#1`) — what Vault._canonical maps back when unambiguous.
_BARE_SHAPE = re.compile(_SHAPE_ALT + _TOKEN_RIGHT)
# A placeholder with more than one `#N` on it (`j.***n#1#1`, `j.***n#1#2`).
_MULTI_NUM = re.compile(_SHAPE_ALT + r"(?P<nums>(?:#\d+){2,})" + _TOKEN_RIGHT_NUM)
_SHAPE_SEP = re.compile(r"[._\-]")
# The model abbreviating placeholders of one IPv4 shape (esv: `10.10.20.x#1/x#2`,
# private `10.10.x.x#1/x.x#2`, `10.10.20.x#1、#2`, `10.10.20.x#1 and x#2`): each
# continuation names that shape's #N; either may carry a port (`x#1:445/x#2`).
# A bare `#N` counts only after `/` or `、` (`, #2` reads as a list number).
# `/24` (CIDR) has no `#` and never matches.
# ponytail: IPv4 shapes only; add the IPv6 `::x` shape if a model abbreviates it.
# Separators stay on one line: `x#1,\n\nx#2` is two lines of text, not a pair.
_SHORT_SEP = r"[ \t]*/[ \t]*|、|[,，;；][ \t]*|[ \t]*[和与及或][ \t]*|[ \t]+(?i:and|or|&)[ \t]+"
_SHORT_BARE_SEP = r"[ \t]*/[ \t]*|、"
_SHORT_PORT = r"(?::\d{1,5})?"
_SHORT_ONE = re.compile(r"(?:(?P<sep>" + _SHORT_SEP + r")(?P<ref>x\.x|x)|(?P<bsep>" + _SHORT_BARE_SEP + r"))"
                        r"#(?P<n>\d+)(?P<port>" + _SHORT_PORT + r")" + _TOKEN_RIGHT_NUM)
_SHORT_TAIL = (r"(?:(?:(?:" + _SHORT_SEP + r")(?:x\.x|x)|(?:" + _SHORT_BARE_SEP + r"))#\d+" + _SHORT_PORT
               + _TOKEN_RIGHT_NUM + r")")
_IP_SHORT = re.compile(_IP_LEFT + r"(?P<shape>\d{1,3}\.\d{1,3}\.(?:\d{1,3}\.x|x\.x))#\d+" + _SHORT_PORT
                       + r"(?P<tail>" + _SHORT_TAIL + r"+)")
# The same continuation left in SPL after unmask_spl restored its head
# (`src="10.10.20.57/x#2"`): the second address would silently never be
# searched, so unresolved() refuses it. SPL is never rewritten here.
# _STRAY_SHORT: the same `x#2` anywhere else (`src=10.10.20.x#1 OR src=x#2`).
_SPL_SHORT = re.compile(r"(?<![\d.])(?:\d{1,3}(?:\.\d{1,3}){3}|\d{1,3}\.\d{1,3}\.(?:\d{1,3}\.x|x\.x)#\d+)"
                        r"\"?" + _SHORT_PORT + r"(?P<frag>" + _SHORT_TAIL + r")")
_STRAY_SHORT = re.compile(r"(?<![\w.*#])x(?:\.x)?#\d+(?!\w)")


def _is_field_name(key: str) -> bool:
    return any(p.search(key) for p, _c in _FIELD_PATTERNS)


def _bare_ok(shape: str) -> bool:
    """A bare (un-numbered) shape is read as a mangled placeholder only when no
    model would write it as a Splunk wildcard: IP shapes and the *** of a
    3+-char user / email. `a*`, `j*@corp.com` (the 1-2-char masks) are also
    ordinary wildcards and stay the model's own."""
    return "*" not in shape or "***" in shape


def _user_shaped(shape: str) -> bool:
    """A user / email mask's form (`j***n`, `x.***n`, `jc**n`, `***@corp.com`,
    `j***n@corp.com`): two or more stars, with a character on both sides of
    them unless it is an email's local part. No model writes `x.***n` as a
    wildcard of its own; `*admin*`, `a*`, `a*b`, `"*** x ***"` aren't this."""
    local, at, _domain = shape.partition("@")
    if "**" not in local:
        return False
    return bool(at) or not (local.startswith("*") or local.endswith("*"))


def _shape_key(shape: str) -> str:
    """Shapes compared loosely where a model mangles them: in a user / email
    local part, separators and case don't count (j.***n ≈ J***N). IP shapes
    only ignore case: their dots carry the address (10.10.20.x is not
    101.0.20.x), and an email domain keeps its dots."""
    if "*" not in shape:
        return shape.lower()
    local, at, domain = shape.partition("@")
    return _SHAPE_SEP.sub("", local).lower() + at + domain.lower()


def strip_tokens(text):
    """Every placeholder -> its lossy shape. For text that is stored or comes
    back from storage: a number only means something inside the run that
    minted it, and in a later run the same `j***n#1` names someone else."""
    return _ANY_TOKEN.sub(lambda m: m.group("shape"), text) if isinstance(text, str) else text


class Vault:
    """Per-run real value <-> placeholder map. In-memory only; one per request
    (or per tool subprocess, mirroring its parent's through share/attach)."""

    def __init__(self):
        self._fwd = {}    # (shape, real) -> (token, n)
        self._rev = {}    # token -> real
        self._last = {}   # shape -> highest number handed out
        self._sink = None  # callable(entry) — tool subprocess reports new entries
        self._lock = threading.Lock()
        self._rx = None   # cached token regex, rebuilt when the map grows
        self._rx_real = None
        self._shape_ix = None  # shape key -> this run's tokens of that shape

    def token(self, shape: str, real: str) -> str:
        """`shape#N`: the lossy mask plus this run's number for `real`. A value
        that already is one of this run's placeholders comes back unchanged —
        re-masking tokenised text by field name (`user="j***n#1"`) would
        otherwise mint a placeholder of a placeholder (`j***1#1`)."""
        with self._lock:
            if real in self._rev:
                return real
            hit = self._fwd.get((shape, real))
            if hit:
                return hit[0]
            n = self._last.get(shape, 0) + 1
            self._put(shape, n, real)
            if self._sink:
                self._sink([shape, n, real])
            return f"{shape}#{n}"

    def _put(self, shape, n, real):
        tok = f"{shape}#{n}"
        if self._rev.get(tok, real) != real:
            raise ValueError("placeholder collision")
        self._fwd[(shape, real)] = (tok, n)
        self._rev[tok] = real
        self._last[shape] = max(n, self._last.get(shape, 0))
        self._rx = self._rx_real = self._shape_ix = None

    def add(self, entry) -> None:
        """Merge one [shape, n, real] entry from the other side of the
        subprocess boundary. A conflicting entry (can't happen with the strictly
        sequential parent→child→parent hand-off) drops the token entirely, so
        it is left masked rather than restored to the wrong value."""
        shape, n, real = entry
        with self._lock:
            try:
                self._put(str(shape), int(n), str(real))
            except ValueError:
                tok = f"{shape}#{n}"
                self._rev.pop(tok, None)
                self._fwd = {k: v for k, v in self._fwd.items() if v[0] != tok}
                self._rx = self._rx_real = self._shape_ix = None

    def entries(self) -> list:
        with self._lock:
            return [[s, n, r] for (s, r), (_t, n) in self._fwd.items()]

    def __len__(self):
        return len(self._rev)

    def __bool__(self):
        # An active vault is truthy even before it holds a value: callers test
        # `if vault:` for "masking is reversible in this request".
        return True

    def _token_rx(self):
        if self._rx is None and self._rev:
            toks = sorted(self._rev, key=len, reverse=True)
            ip = "|".join(re.escape(t) for t in toks if _IP_TOKEN.fullmatch(t))
            other = "|".join(re.escape(t) for t in toks if not _IP_TOKEN.fullmatch(t))
            parts = ([f"{_IP_LEFT}(?:{ip})"] if ip else []) + ([f"{_TOKEN_LEFT}(?:{other})"] if other else [])
            self._rx = re.compile(f"(?:{'|'.join(parts)}){_TOKEN_RIGHT_NUM}")
        return self._rx

    def unmask_text(self, text, mark=None):
        """Placeholders -> real values, for text shown to the analyst. A
        placeholder this run never minted (invented by the model, or a stale one
        from another run) drops to its lossy shape, so it can neither be stored
        with a number nor be read as this run's value of that number. With
        ``mark`` (UNRESOLVED_MARK), such a shape that looks like one of this
        run's values is shown flagged (`j***n [unresolved]`): never guessed."""
        if not isinstance(text, str):
            return text
        text = self._expand_short(text, mark)
        text = self._drop_unknown(text, mark)
        rx = self._token_rx()
        return rx.sub(lambda m: self._rev[m.group(0)], text) if rx else text

    def _expand_short(self, text, mark=None):
        """`10.10.20.x#1/x#2` -> `10.10.20.x#1/10.10.20.x#2` (_IP_SHORT), so
        both restore. A continuation becomes a placeholder only when this run
        minted that exact `<shape>#N`; otherwise it is left as written, flagged
        with ``mark`` — never read as some other value."""
        def chain(m):
            shape, tail, base = m.group("shape"), m.group("tail"), m.start("tail")
            out, pos = [], 0
            for p in _SHORT_ONE.finditer(tail):
                out.append(tail[pos:p.start()])
                pos = p.end()
                ref, tok = p.group("ref") or "", f"{shape}#{p.group('n')}"
                if tok in self._rev and (ref != "x.x" or shape.endswith("x.x")):
                    out.append((p.group("sep") or p.group("bsep")) + tok + p.group("port"))
                elif mark and not text.startswith(" " + mark, base + p.end()):
                    out.append(f"{p.group(0)} {mark}")
                else:
                    out.append(p.group(0))
            return m.group(0)[:base - m.start()] + "".join(out) + tail[pos:]
        return _IP_SHORT.sub(chain, text) if self._rev else text

    def _canonical(self, shape, n=None):
        """This run's token for a placeholder the model mangled (dot dropped,
        case changed, #N lost): the one token whose shape matches loosely and,
        when a number is given, has that number. None when nothing or more than
        one value fits — never a guess between values or runs."""
        if self._shape_ix is None:
            ix = {}
            for tok in self._rev:
                ix.setdefault(_shape_key(tok.rsplit("#", 1)[0]), []).append(tok)
            self._shape_ix = ix
        cands = self._shape_ix.get(_shape_key(shape), [])
        if n is not None:
            # A number this run never gave that shape is not a typo of the one
            # it did: it is a placeholder from another run (history, a KB fact)
            # naming someone else. Only the same number counts.
            same = [t for t in cands if t.rsplit("#", 1)[1] == n]
            return same[0] if len(same) == 1 else None
        return cands[0] if len(cands) == 1 else None

    def _drop_unknown(self, text, mark=None):
        """Numbered placeholders the model mangled (`j***n#1` for `j.***n#1`)
        -> this run's token when one value with that number fits (_canonical).
        A placeholder WITHOUT its number is never mapped to a value, even when
        only one fits: the model's intent behind it is unknown, and rc5 showed
        it naming the wrong person (`通知用户 j***n` on m.zhang's alert would
        have become j.chen). Anything placeholder-shaped that can't be pinned
        stays its lossy shape — flagged with ``mark`` when it looks like one of
        this run's values. Never applied with a mark to SPL (unmask_spl)."""
        # Text under a non-SPL key gets the flag even when it reads like SPL
        # (a `next_steps` item): a copied query then fails loudly instead of
        # running `j***n` as a wildcard.
        def flag(shape, whole, end):
            if not mark or not _bare_ok(shape) or _shape_key(shape) not in self._shape_ix:
                return whole
            if text_ref[0].startswith(" " + mark, end):
                return whole  # already flagged (unmasked twice)
            return f"{whole} {mark}"
        def tok(m):
            t = m.group(0)
            if t in self._rev:
                return t
            for i in (1, 2):  # glued to CJK text (`自j***n#1`): the shape took a letter of it
                if t[i:] in self._rev:
                    return t
            hit = self._canonical(m.group("shape"), t.rsplit("#", 1)[1])
            return hit or flag(m.group("shape"), m.group("shape"), m.end())
        def multi(m):
            # `j.***n#1#1`: the model repeated the token's own number -> that
            # token once. Different numbers (`#1#2`) can't be told apart: never
            # guess, flag it like a placeholder without its number.
            shape, nums = m.group("shape"), re.findall(r"\d+", m.group("nums"))
            if len(set(nums)) == 1:
                hit = f"{shape}#{nums[0]}" if f"{shape}#{nums[0]}" in self._rev else self._canonical(shape, nums[0])
                if hit:
                    return hit
            return flag(shape, shape, m.end())
        self._canonical("")  # build the shape index
        text_ref = [text]
        text = _MULTI_NUM.sub(multi, text)
        text_ref[0] = text
        # Bare shapes first, each flagged at most; then numbered ones (a dropped
        # number below is flagged there, not read again as a bare shape).
        text = _BARE_SHAPE.sub(lambda m: flag(m.group("shape"), m.group(0), m.end()), text)
        text_ref[0] = text
        return _ANY_TOKEN.sub(tok, text)

    def unresolved(self, text) -> list:
        """Placeholder shapes left in ``text`` (after unmask_spl) that stand for
        a value of this run but couldn't be pinned to one. In a search they
        would act as wildcards on real data (`j***n` matches j.chen and jdoe),
        so run_spl refuses rather than run them."""
        if not isinstance(text, str):
            return []
        self._canonical("")  # build the shape index
        # A one-star shape (`j*`) is also an ordinary wildcard, so it is never
        # MAPPED to a placeholder (_drop_unknown); but when this run did mint a
        # `j*#N`, a bare `j*` is most likely that placeholder with its number
        # dropped, and searching `user=j*` would sweep over real names: refuse.
        # rc12: the model also invents shapes no value of this run has
        # (`x.***n` for `j.***n#1`: wrong letter, number dropped). Its `***` is
        # just as much a wildcard on real data, so any bare user / email shape
        # (_user_shaped) or IP shape is refused whatever this run holds, even
        # nothing (a model told to drop a #N must not then run the bare shape).
        # The model's own `*admin*`, `a*b`, `10.10.*` are not these shapes.
        def held(shape):
            if _shape_key(shape) in self._shape_ix:
                return True
            return _user_shaped(shape) if "*" in shape else True
        left = [m.group(0) for m in _BARE_SHAPE.finditer(text) if held(m.group("shape"))]
        if not self._rev:
            return left  # the checks below need this run's tokens
        has_ip = any(_IP_TOKEN.fullmatch(t) for t in self._rev)
        left += [m.group("frag").strip() for m in _SPL_SHORT.finditer(text)]
        if has_ip:
            left += [m.group(0) for m in _STRAY_SHORT.finditer(text)]
        # A real value of this run with a placeholder number stuck on it
        # (`user="j.chen#1"`): the model mixed the value with its token. The
        # search would silently find nothing, so refuse it too.
        with self._lock:
            reals = sorted({r for (_s, r) in self._fwd if r}, key=len, reverse=True)
        low = text.lower()
        for r in reals:
            if r.lower() + "#" in low:
                left += [m.group(0) for m in re.finditer(
                    rf"(?<![A-Za-z0-9_.@*#-]){re.escape(r)}#\d+", text, re.I)]
        return left

    def unminted(self, spl) -> list:
        """Numbered placeholders in the model's own SPL (BEFORE unmask_spl) that
        are no token of this run, even mangled (_canonical). unmask_spl drops
        them to their shape, and unresolved() refuses a bare shape only for the
        kinds of value this run holds: in a run holding only IPs, `j.***n#1`
        would run as `user="j.***n"`. The #N shows it was meant as a
        placeholder, so it is refused whatever the run holds, even nothing."""
        if not isinstance(spl, str):
            return []
        self._canonical("")  # build the shape index
        return [m.group(0) for m in _ANY_TOKEN.finditer(spl) if m.group(0) not in self._rev
                and not self._canonical(m.group("shape"), m.group(0).rsplit("#", 1)[1])]

    def unmask_spl(self, spl: str) -> str:
        """Placeholders -> real values inside an SPL string about to execute or be
        shown as a runnable query. Each value becomes a string literal: inside an
        existing "..." it is escaped in place, elsewhere it is wrapped in quotes,
        so a real value can never become SPL syntax (pipes, brackets, AND/OR, a
        command name). A placeholder in command position (`| <token>`) is
        refused — no real value is ever a command. The caller must still run the
        read-only guard on the RESULT; this only guarantees well-formed literals.
        Unknown placeholders drop to their lossy shape first (see unmask_text)."""
        spl = self._drop_unknown(spl) if spl else spl
        rx = self._token_rx()
        matches = list(rx.finditer(spl)) if rx and spl else []
        if not matches:
            return spl
        # Quote state at every offset: inside "..." (backslash escapes honoured).
        quoted, in_q, esc = [], False, False
        for c in spl:
            quoted.append(in_q)
            if esc:
                esc = False
            elif in_q and c == "\\":
                esc = True
            elif c == '"':
                in_q = not in_q
        out, pos = [], 0
        for m in matches:
            q = quoted[m.start()]
            before = spl[:m.start()].rstrip()
            if not q and (not before or before[-1] in "|["):
                raise ValueError("a masked value cannot be used as a command")
            real = self._rev[m.group(0)]
            lit = real.replace("\\", "\\\\").replace('"', '\\"')
            out.append(spl[pos:m.start()])
            # A restored IP glued to the text before it (`dest=x@<tok>`,
            # `url=http://<tok>/p`) goes in bare: quoting it would put a quote
            # mid-term (`x@"10.1.2.3"`). Only when the value is address
            # characters alone. Anywhere else it stays a string literal — a
            # bare IP in eval / where / cidrmatch / IN is invalid SPL.
            glued = m.start() > 0 and (spl[m.start() - 1].isalnum() or spl[m.start() - 1] in "@:/")
            # Also glued when `@` follows: the user half of `dest=<tok>@10.1.2.3`.
            glued = glued or spl[m.end():m.end() + 1] == "@"
            plain = _IP_CHARS.fullmatch(real) if _IP_TOKEN.fullmatch(m.group(0)) else _PLAIN_NAME.fullmatch(real)
            # Outside a value position (a field name: `eval <tok>=1`, `by <tok>`,
            # `stats <tok>`, a function argument, a bare search term) a plain
            # name goes back verbatim, so the SPL round-trips exactly (quoting
            # made `stats "count"` / `"user"="user"`). Anything else — or a
            # boolean keyword — stays a string literal.
            name_pos = (not q and plain and not _IP_TOKEN.fullmatch(m.group(0))
                        and not _SPL_VALUE_POS.search(before[-8:])
                        and not _SPL_IN_POS.search(spl[max(0, m.start() - 2000):m.start()])
                        and not _in_value_function(spl, quoted, m.start())
                        and real.upper() not in _SPL_KEYWORDS and not real.startswith("-"))
            bare = not q and ((glued and plain) or name_pos)
            out.append(lit if q or bare else f'"{lit}"')
            pos = m.end()
        out.append(spl[pos:])
        return "".join(out)

    def hints(self, obj, cap: int = 200) -> list:
        """[shape, real] for every value this run restored that appears in `obj`
        (a restored conclusion). Sent along with that conclusion so a later
        request that posts it back to the LLM (the incident exec summary) can
        mask those values again even where only free text names them."""
        strings = []

        def walk(o):
            if isinstance(o, dict):
                for v in o.values():
                    walk(v)
            elif isinstance(o, list):
                for v in o:
                    walk(v)
            elif isinstance(o, str):
                strings.append(o.lower())
        walk(obj)
        text = "\n".join(strings)
        return [[s, r] for s, _n, r in self.entries() if r and r.lower() in text][:cap]

    def relock(self, obj):
        """Placeholders -> their lossy shape (`j***n#1` -> `j***n`) in every
        string of a JSON-like doc, for text that outlives this run and feeds
        later prompts (a KB fact): the real value must not be stored there, and
        the number would name a different value in the next run's vault."""
        if isinstance(obj, dict):
            return {k: self.relock(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.relock(v) for v in obj]
        return strip_tokens(obj)

    def unmask_obj(self, obj, mark=None):
        """unmask_text over every string in a JSON-like result; values under an
        SPL-ish key (spl / query / search, or *_spl / *_query / *_search) go
        through unmask_spl so they stay runnable — never with ``mark``, which
        would turn into search text. An SPL that can't be unmasked is left
        masked."""
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                key = str(k).lower()
                if isinstance(v, str) and (key in ("spl", "query", "search") or key.endswith(("_spl", "_query", "_search"))):
                    try:
                        out[k] = self.unmask_spl(v)
                    except ValueError:
                        out[k] = strip_tokens(v)  # shown/saved masked, never with a run's numbers
                else:
                    out[k] = self.unmask_obj(v, mark)
            return out
        if isinstance(obj, list):
            return [self.unmask_obj(v, mark) for v in obj]
        return self.unmask_text(obj, mark)

    def mask_known(self, text):
        """Real values this run already tokenised -> their placeholders, wherever
        they appear (a raw log line, a Splunk error echoing the executed query).
        Catches what field-name / pattern masking can't see, e.g. a username
        inside free text. Case-insensitive: logs spell the same account `JChen`
        and `jchen`."""
        if not isinstance(text, str) or not self._fwd:
            return text
        with self._lock:
            if self._rx_real is None:
                reals = {r.lower(): t for (_s, r), (t, _n) in self._fwd.items() if r}
                simple = {r for r in reals if _RUN.fullmatch(r)}
                self._rx_real = (reals, simple, [r for r in reals if r not in simple],
                                 max((r.count(".") for r in simple), default=0))
            reals, simple, other, max_dots = self._rx_real
        # One regex over every real value costs text size x value count (12 s
        # for 790 KB and 20k values). Keep only the values that can occur here.
        # A match starts at a run of [\w.@*#-] and ends at the run's end or
        # before a `.` in it, so the candidates are those run prefixes.
        folds = (text.lower(),) if text.isascii() else (text.lower(), text.casefold())
        cands = set()
        for low in folds:
            for run in _RUN.findall(low):
                cands.add(run)
                end = -1
                for _ in range(max_dots + 1):  # value's own dots + the one ending it
                    end = run.find(".", end + 1)
                    if end < 0:
                        break
                    cands.add(run[:end])
        present = [r for r in simple if r in cands or r.casefold() in cands]
        present += [r for r in other if any(r in f or r.casefold() in f for f in folds)]
        if not present:
            return text
        alts = "|".join(re.escape(r) for r in sorted(present, key=len, reverse=True))
        rx = re.compile(rf"(?<![A-Za-z0-9_.@*#-])(?:{alts})(?![A-Za-z0-9_@*#-])", re.I)
        def sub(m):
            if _type_word_at(m):
                return m.group(0)  # `risk_object_type=="system"` names a type, not the account SYSTEM
            # A case fold that lower() doesn't mirror (rare Unicode) fails closed.
            return reals.get(m.group(0).lower(), "[REDACTED]")
        return rx.sub(sub, text)

    def mask_known_obj(self, obj):
        """mask_known over every string value and key of a JSON-like doc (a key
        can be data: a column named after a user). Non-string scalars are left
        alone, so a value that happens to equal a JSON literal (a user named
        `null`) can't corrupt the doc."""
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                # A key that is a field name (`user`) stays one even when some
                # user happens to be called that; any other key can be data.
                mk = self.mask_known(k) if isinstance(k, str) and not _is_field_name(k) else k
                # risk_object_type / entity_type values and *_field names are
                # types / field names, never a value (a user called `system`).
                skip = isinstance(k, str) and isinstance(v, str) and (
                    (_risk_name(k) in _RISK_PROTECTED and v.strip().lower() in _RISK_TYPE_WORDS)
                    or _names_a_field(k, obj))
                out[mk if mk not in out else k] = v if skip and isinstance(v, str) else self.mask_known_obj(v)
            return out
        if isinstance(obj, list):
            return [self.mask_known_obj(v) for v in obj]
        return self.mask_known(obj)

    # -- hand-off to the agent's tool subprocess -------------------------------
    # The MCP tool subprocess masks rows the parent never saw and must restore
    # placeholders the parent created. Both sides exchange entries through a
    # per-turn temp file whose lines are Fernet-encrypted with a key that exists
    # only in memory (parent + the child's env). A crash that leaves the file
    # behind leaves ciphertext under a key that died with the processes.

    def share(self):
        """Write this vault to a fresh encrypted file -> (path, key). Raises if
        the cipher is unavailable (caller then runs the tools without a vault)."""
        from cryptography.fernet import Fernet
        key = Fernet.generate_key()
        f = Fernet(key)
        fd, path = tempfile.mkstemp(prefix="copilot_vault_", suffix=".bin")
        with os.fdopen(fd, "wb") as fh:
            for e in self.entries():
                fh.write(f.encrypt(json.dumps(e, ensure_ascii=False).encode("utf-8")) + b"\n")
        return path, key.decode("ascii")

    def absorb(self, path: str, key: str) -> None:
        """Merge every entry in a shared file (parent: after the turn; child: at
        start). Unreadable lines — e.g. a half-written one from a killed
        subprocess — are skipped: the token then simply stays masked."""
        from cryptography.fernet import Fernet, InvalidToken
        f = Fernet(key.encode("ascii"))
        with open(path, "rb") as fh:
            for line in fh:
                try:
                    self.add(json.loads(f.decrypt(line.strip())))
                except (InvalidToken, ValueError, TypeError):
                    continue

    @classmethod
    def attach(cls, path: str, key: str):
        """Tool-subprocess side: load the parent's entries and report every new
        one back by appending to the same file."""
        from cryptography.fernet import Fernet
        v = cls()
        v.absorb(path, key)
        f = Fernet(key.encode("ascii"))

        def sink(entry):
            # Append, never create: once the parent has absorbed and removed the
            # file (turn over or timed out) a straggling tool call must not leave
            # a new one behind; its mask call then fails closed instead.
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | getattr(os, "O_BINARY", 0))
            with os.fdopen(fd, "ab") as fh:
                fh.write(f.encrypt(json.dumps(entry, ensure_ascii=False).encode("utf-8")) + b"\n")
        v._sink = sink
        return v


# The request's active vault, per thread: the MCP server runs concurrent
# requests in worker threads of one process, and each request runs
# begin_vault .. end_vault in its own thread, so a process-global let one
# request mask with (and read) another's vault. REST handlers run one request
# per process; the same per-thread slot covers them. activate() sets the
# PROCESS default instead: the agent's tool subprocess joins one vault at
# import and may run its tools in other threads. end_vault() MUST run in a
# finally — threads and pooled handler processes are reused.
_LOCAL = threading.local()
_UNSET = object()
_PROCESS = None

# Appended to the agent's system prompt while a vault is active. Its examples
# use #0, a number Vault.token never hands out (it counts from 1), so a model
# that copies an example (rc5: `j***n`) gets an unresolved placeholder, never
# a real value.
PLACEHOLDER_NOTE = """

关于脱敏占位符：数据里形如 192.0.2.x#0、x***x#0、***@example.com#0 的值是脱敏占位符（这里的 #0 只是示例），每个编号对应一个真实值。
在 SPL 条件和结论里**逐字原样**复制它们，包括其中的点、下划线和 #编号（如 src_ip="192.0.2.x#0"、user="x.***x#0"），
系统执行前会自动换回真实值；不要缩写或去掉 #编号，不要改写成通配符或网段，也不要自己编造新的编号。"""


# Shown after a placeholder the model wrote without its number (unmask_text
# with mark=): it is never guessed, so the analyst sees it is not resolved.
UNRESOLVED_MARK = {"zh": "[未还原]", "en": "[unresolved]"}


def unresolved_mark(lang) -> str:
    return UNRESOLVED_MARK["zh" if str(lang or "").lower().startswith("zh") else "en"]


def begin_vault(mode: str):
    """Activate a fresh vault for this request (this thread) when masking is
    cloud or private; returns it (None for airgapped, which masks nothing)."""
    _LOCAL.vault = Vault() if mode in (MODE_CLOUD, MODE_PRIVATE) else None
    return _LOCAL.vault


def activate(vault) -> None:
    """Process-wide vault (the tool subprocess), seen by threads without one."""
    global _PROCESS
    _PROCESS = vault


def _active():
    v = getattr(_LOCAL, "vault", _UNSET)
    return _PROCESS if v is _UNSET else v


def active_vault():
    """The calling thread's vault (else the process default). Masking itself
    reads _active() directly, so a caller stubbing this can't change it."""
    return _active()


def end_vault() -> None:
    """End this thread's request vault. Leaves the process default alone: one
    MCP request ending must not drop another thread's view of it."""
    _LOCAL.__dict__.pop("vault", None)


def deactivate() -> None:
    """Clear the process default set by activate() (tool subprocess, tests)."""
    global _PROCESS
    _PROCESS = None


def demo():
    """Offline self-check — focus on SPL stats/rename provenance masking."""
    # alias extraction
    assert spl_alias_map("stats count by user | rename src_ip AS attacker") == {"attacker": "src_ip"}
    m = spl_alias_map("stats values(user) AS who dc(src_ip) AS nip by host")
    assert m.get("who") == "user" and m.get("nip") == "src_ip", m
    assert spl_alias_map("stats count AS total by host") == {}          # count() -> no source
    assert spl_alias_map("| rename a* AS b*") == {}                     # wildcards skipped

    # THE GAP: a renamed username column leaks under plain field-name masking,
    # but mask_spl_rows recovers provenance and redacts it.
    assert mask_doc({"attacker": "alice"}, "cloud")["attacker"] == "alice"  # leak
    rows = mask_spl_rows(
        "search x | rename user AS attacker | stats count by attacker",
        [{"attacker": "alice", "count": "3"}], "cloud",
    )
    assert rows[0]["attacker"] == "a***e" and rows[0]["count"] == "3", rows

    # ordinary (non-renamed) stats output is unchanged vs mask_doc
    assert mask_spl_rows("stats count by user", [{"user": "bob", "count": "2"}], "cloud") == \
        [mask_doc({"user": "bob", "count": "2"}, "cloud")]

    # multivalue cell (stats values(src_ip) AS ips) masked per element (cloud /24)
    mv = mask_spl_rows("stats values(src_ip) AS ips by host",
                       [{"ips": ["10.0.0.1", "10.0.0.2"], "host": "h1"}], "cloud")
    assert mv[0]["ips"] == ["10.0.0.1", "10.0.0.2"] or all(v.endswith(".x") for v in mv[0]["ips"]), mv
    assert mv[0]["ips"] == ["10.0.0.x", "10.0.0.x"], mv

    # airgapped is a passthrough
    assert mask_spl_rows("rename user AS a", [{"a": "alice"}], "airgapped") == [{"a": "alice"}]
    print("copilot_masking self-check OK")


if __name__ == "__main__":
    demo()
