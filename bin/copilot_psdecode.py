# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Deterministic decoding of PowerShell encoded commands (2.0.17, run-facts #10).

R4: the model decoded a `powershell -enc <base64>` payload itself, got it wrong
and reported an invented domain as an IOC. Wherever alert fields, caller
context or run_spl rows carry such a payload, the decoded text is attached as a
sibling `decoded_command` field BEFORE masking, so the model reads the real
command and masking then treats it like any other text (URLs / IPs / domains in
it masked per mode, restorable through the vault).

Only decodes — nothing is ever executed. Invalid base64 / non-text output is
ignored; input and output are size-capped. A `decoded_command` key already in
the data is dropped first and look-alikes in text are renamed: logs are
attacker-controlled, and the prompt tells the model to trust this field. In
cloud / private the LLM-bound copy also swaps each decoded payload for a
placeholder (``redact``): the base64 carries values masking can't see.
"""

import base64
import binascii
import json
import re

FIELD = "decoded_command"
MAX_B64 = 16000      # chars of base64 looked at per payload
MAX_DECODED = 4000   # chars of decoded text kept per field
_MAX_PER_TEXT = 4
PLACEHOLDER = "<base64 payload, decoded below>"
PLACEHOLDER_OVER_CAP = "<base64 payload, not decoded>"
PLACEHOLDER_BARE = "<base64 payload>"
# decoded_command / Decoded-Command / decoded command written by the log source.
_FORGED = re.compile(r"decoded[\s_-]*command", re.I)
_FORGED_AS = "log_claimed_decoding"

# Appended to the investigate / triage system prompts (both engines).
PROMPT_NOTE = """

关于编码命令：告警/日志里的 PowerShell 编码命令（-enc / -EncodedCommand 等后面的 base64，以及 FromBase64String(...)）已由系统确定性解码，结果放在同级字段 decoded_command。**不要自己解码 base64**，一律以 decoded_command 为准；其中出现的域名 / IP / URL 是一手 IOC，可用时在告警时间窗内用 run_spl 回查代理 / 防火墙 / DNS 日志。没有 decoded_command 的 base64 视为无法解码，不要猜测其内容。"""

# -e / -ec / -en / -enc / … / -EncodedCommand (any prefix PowerShell accepts),
# with -, / or an en/em dash as the switch character.
_ENC = re.compile(r"(?:^|[\s\"'])[-/–—](?:ec|e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?)"
                  r"\s+[\"']?([A-Za-z0-9+/]{8,}={0,2})", re.I)
_FROM_B64 = re.compile(r"FromBase64String\(\s*[\"']([A-Za-z0-9+/]{8,}={0,2})[\"']\s*\)", re.I)


def _b64(s):
    s = s[:MAX_B64]
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None


def _texty(t):
    """Readable command text: printable, and mostly ASCII — random base64-ish
    words (`grep -e abcdefgh`) decode to printable CJK as UTF-16, not to ASCII."""
    if not t or "\x00" in t:
        return False
    ok = sum(1 for ch in t if ch.isprintable() or ch in "\r\n\t")
    ascii_ = sum(1 for ch in t if ord(ch) < 128)
    return ok / len(t) >= 0.95 and ascii_ / len(t) >= 0.8


def _utf16(raw):
    if not raw or len(raw) % 2:
        return None
    try:
        t = raw.decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    return t if _texty(t) else None


def _any_text(raw):
    t = _utf16(raw)
    if t:
        return t
    try:
        t = raw.decode("utf-8")
    except (UnicodeDecodeError, AttributeError):
        return None
    return t if _texty(t) else None


def _payloads(text):
    """(start, end, decoded) for every base64 payload in ``text`` that decodes
    to command text, in text order."""
    out = []
    for m in _ENC.finditer(text):
        raw = _b64(m.group(1))
        t = _utf16(raw) if raw else None  # -EncodedCommand is always UTF-16LE
        if not t:
            # Logged command lines get cut (field / _raw limits): decode the
            # whole 4-char groups and drop a trailing half code unit.
            body = m.group(1).rstrip("=")
            raw = _b64(body[:len(body) // 4 * 4])
            t = _utf16(raw[:len(raw) // 2 * 2]) if raw else None
            t = t and t + " …[truncated]"
        elif len(m.group(1)) > MAX_B64:  # only the first MAX_B64 chars were decoded
            t += " …[truncated]"
        if t:
            out.append((m.start(1), m.end(1), t))
    for m in _FROM_B64.finditer(text):
        raw = _b64(m.group(1))
        t = _any_text(raw) if raw else None
        if t:
            out.append((m.start(1), m.end(1), t))
    return sorted(out)


def _scan(text):
    """(decoded list ≤ _MAX_PER_TEXT, payload spans with whether each one's
    decoding was kept)."""
    if not isinstance(text, str) or len(text) < 10:
        return [], []
    kept, spans = [], []
    for start, end, t in _payloads(text):
        if t not in kept and len(kept) < _MAX_PER_TEXT:
            kept.append(t)
        spans.append((start, end, t in kept))
    return kept, spans


def decode_text(text):
    """Decoded commands found in ``text`` (in order, deduped), or []."""
    return _scan(text)[0]


def _defang(s):
    """Log text is attacker-controlled and the prompt tells the model to trust
    ``decoded_command``: a look-alike written into the data must not read as it."""
    return _FORGED.sub(_FORGED_AS, s)


def _redacted(text, spans, bare=False):
    """``text`` with each payload replaced by a placeholder. The raw base64
    carries values masking can't see (the model could decode them itself); the
    decoding beside it is masked."""
    for start, end, kept in reversed(spans):
        ph = PLACEHOLDER_BARE if bare else PLACEHOLDER if kept else PLACEHOLDER_OVER_CAP
        text = text[:start] + ph + text[end:]
    return text


def strip_payloads(text):
    """``text`` with every decodable payload swapped for a bare placeholder and
    nothing appended — for model inputs read as raw log samples (onboarding)
    or cut to a few chars (get_fields), where a decoding can't ride along."""
    spans = _scan(text)[1]
    return _redacted(text, spans, bare=True) if spans else text


def sample_text(value, cap):
    """One field sample for the model in cloud / private: payload replaced and
    the decoding appended when it fits ``cap``, else just the placeholder."""
    s = enrich_text(value, redact=True)
    return s if len(s) <= cap else _defang(strip_payloads(value))[:cap]


def _join(decoded):
    return "\n---\n".join(_defang(t) for t in decoded)[:MAX_DECODED]


def enrich_obj(obj, redact=False):
    """Copy of a JSON-like value: every dict whose string values hold encoded
    PowerShell gets ``decoded_command``; nested dicts / lists are walked. A
    ``decoded_command`` key already there is dropped and look-alikes in strings
    are defanged. ``redact`` (the LLM-bound copy in cloud / private) also
    replaces the payloads with a placeholder."""
    if isinstance(obj, dict):
        out = {}
        found = []
        for k, v in obj.items():
            if k == FIELD:
                continue
            key = _defang(k) if isinstance(k, str) else k
            if isinstance(v, str):
                decoded, spans = _scan(v)
                found += [t for t in decoded if t not in found]
                out[key] = _defang(_redacted(v, spans) if redact and spans else v)
            else:
                out[key] = enrich_obj(v, redact)
        if found:
            out[FIELD] = _join(found)
        return out
    if isinstance(obj, list):
        return [enrich_obj(v, redact) for v in obj]
    if isinstance(obj, str):
        return _defang(obj)
    return obj


def enrich_text(text, redact=False):
    """Same for raw text: a JSON object/array is enriched in place (re-serialised),
    plain text gets a `decoded_command:` line appended. Unchanged when there is
    nothing to decode or defang."""
    if not isinstance(text, str) or not text:
        return text
    try:
        doc = json.loads(text)
    except (TypeError, ValueError):
        doc = None
    if isinstance(doc, (dict, list)):
        new = enrich_obj(doc, redact)
        return text if new == doc else json.dumps(new, ensure_ascii=False)
    found, spans = _scan(text)
    body = _defang(_redacted(text, spans) if redact and spans else text)
    return f"{body}\n{FIELD}: {_join(found)}" if found else body
