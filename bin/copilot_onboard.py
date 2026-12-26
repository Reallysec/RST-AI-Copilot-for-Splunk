# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""数据接入助手 —— 纯 Python 部分（无 splunk import，可直接单测）。

流程：粘一段原始日志（或从已有 sourcetype 采样）→ `analyze` 启发式判定格式 /
时间戳 / 字段候选 → LLM 出一份结构化 `spec`（props 键 + rex 抽取 + eval + CIM
映射；见 copilot_prompts.ONBOARD_SYSTEM_PROMPT）→ 这里把 spec **确定性地**渲染
成 props.conf / transforms.conf 文本（LLM 不直接写 conf，语法错误在渲染层就
没了）→ `dryrun_spl` 拼一条只读 SPL 在真数据上算每个字段的抽取率 → `apply`
把 conf 写进目标 app 的 local/，先备份。

ponytail: 格式判定是几条正则的投票，不是解析器。JSON / kv / csv / syslog /
多行 五类覆盖了 Splunk 客户 9 成的自定义源；剩下的（二进制、固定宽度）LLM
在 generate 里自己判，这里只是给它一个起点。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import time
from configparser import RawConfigParser
from datetime import datetime

from copilot_coded import CodedValueError

MAX_SAMPLE_LINES = 200
MAX_SAMPLE_CHARS = 60_000

# (strptime 格式, 正则, 对应 Splunk TIME_FORMAT)。顺序 = 优先级：越具体越靠前。
_TS_PATTERNS: list[tuple[str, str, str]] = [
    ("%Y-%m-%dT%H:%M:%S.%f%z", r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+[+-]\d{2}:?\d{2}", "%Y-%m-%dT%H:%M:%S.%N%:z"),
    ("%Y-%m-%dT%H:%M:%S%z", r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:?\d{2}", "%Y-%m-%dT%H:%M:%S%:z"),
    ("%Y-%m-%dT%H:%M:%S.%fZ", r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z", "%Y-%m-%dT%H:%M:%S.%NZ"),
    ("%Y-%m-%dT%H:%M:%SZ", r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", "%Y-%m-%dT%H:%M:%SZ"),
    ("%Y-%m-%dT%H:%M:%S.%f", r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+", "%Y-%m-%dT%H:%M:%S.%N"),
    ("%Y-%m-%dT%H:%M:%S", r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", "%Y-%m-%dT%H:%M:%S"),
    ("%Y-%m-%d %H:%M:%S.%f", r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+", "%Y-%m-%d %H:%M:%S.%N"),
    ("%Y-%m-%d %H:%M:%S", r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", "%Y-%m-%d %H:%M:%S"),
    ("%Y/%m/%d %H:%M:%S", r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}", "%Y/%m/%d %H:%M:%S"),
    ("%d/%b/%Y:%H:%M:%S", r"\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}", "%d/%b/%Y:%H:%M:%S"),
    ("%b %d %H:%M:%S", r"[A-Z][a-z]{2} {1,2}\d{1,2} \d{2}:\d{2}:\d{2}", "%b %d %H:%M:%S"),
    ("%m/%d/%Y %H:%M:%S", r"\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2}", "%m/%d/%Y %H:%M:%S"),
    ("epoch", r"(?<![\d.])1[5-9]\d{8}(?:\.\d{1,6})?(?![\d.])", "%s"),
]
_KV_RE = re.compile(r'\b([A-Za-z_][A-Za-z0-9_.\-]*)=("[^"]*"|\'[^\']*\'|[^\s,;]+)')
_SYSLOG_RE = re.compile(r"^(?:<\d{1,3}>)?[A-Z][a-z]{2} {1,2}\d{1,2} \d{2}:\d{2}:\d{2} (\S+) ([A-Za-z0-9_./-]+)(?:\[\d+\])?:")
_CSV_DELIMS = (",", "\t", "|", ";")

# CIM 最小必填字段表 —— Free 许可 / 没装 CIM app 时的兜底。装了 CIM 用
# `| datamodel <Model> search | head 0` 或 REST 拿真清单（handler 里做）。
CIM_MIN_FIELDS: dict[str, list[str]] = {
    "Authentication": ["action", "app", "dest", "src", "user"],
    "Network_Traffic": ["action", "bytes", "dest", "dest_port", "src", "src_port", "transport"],
    "Web": ["action", "dest", "src", "status", "uri_path", "http_method", "user_agent"],
    "Endpoint": ["dest", "user", "process_name", "process", "action"],
    "Change": ["action", "dest", "object", "user", "status"],
    "Malware": ["action", "dest", "signature", "file_name"],
}


# ---------------------------------------------------------------------------
# analyze
# ---------------------------------------------------------------------------
def _clip_sample(sample: str) -> list[str]:
    lines = [ln.rstrip("\r") for ln in (sample or "")[:MAX_SAMPLE_CHARS].split("\n")]
    lines = [ln for ln in lines if ln.strip()]
    return lines[:MAX_SAMPLE_LINES]


def _is_json(line: str) -> dict | None:
    s = line.strip()
    if not (s.startswith("{") and s.endswith("}")):
        return None
    try:
        v = json.loads(s)
        return v if isinstance(v, dict) else None
    except ValueError:
        return None


def _flatten(d: dict, prefix: str = "", out: dict | None = None, depth: int = 0) -> dict:
    out = {} if out is None else out
    for k, v in d.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict) and depth < 3:
            _flatten(v, key + ".", out, depth + 1)
        else:
            out[key] = v
    return out


def _csv_delim(lines: list[str]) -> str | None:
    """所有行的分隔符个数一致（≥1）才算 csv。"""
    for d in _CSV_DELIMS:
        counts = [ln.count(d) for ln in lines[:20]]
        if counts and counts[0] >= 1 and len(set(counts)) == 1:
            return d
    return None


def detect_timestamp(lines: list[str]) -> dict | None:
    """返回 {value, strptime, time_format, prefix, hits}。多数行都能命中同一模式才算。"""
    best = None
    for strp, rx, tf in _TS_PATTERNS:
        crx = re.compile(rx)
        hits, first, prefix = 0, None, ""
        for ln in lines[:50]:
            m = crx.search(ln)
            if not m:
                continue
            if strp != "epoch":
                try:  # 无年份的 syslog 时间戳补个年，避开 strptime 的闰日歧义警告
                    v, f = (("2024 " + m.group(0), "%Y " + strp) if "%Y" not in strp else (m.group(0), strp))
                    datetime.strptime(v, f)
                except ValueError:
                    continue
            hits += 1
            if first is None:
                first, prefix = m.group(0), ln[: m.start()]
        if hits and (best is None or hits > best["hits"]):
            best = {"value": first, "strptime": strp, "time_format": tf, "prefix": prefix, "hits": hits}
    if not best or best["hits"] < max(1, len(lines[:50]) // 2):
        return best if best and best["hits"] >= 1 else None
    return best


def analyze(sample: str) -> dict:
    """启发式判定：格式、时间戳、字段候选、是否多行。不调 LLM。"""
    lines = _clip_sample(sample)
    if not lines:
        return {"format": "empty", "line_count": 0, "fields": [], "timestamp": None,
                "multiline": False, "sample_lines": []}
    json_rows = [j for j in (_is_json(ln) for ln in lines) if j is not None]
    fmt, fields, extra = "unknown", [], {}
    if len(json_rows) >= max(1, len(lines) * 0.8):
        fmt = "json"
        keys: dict[str, int] = {}
        for row in json_rows:
            for k in _flatten(row):
                keys[k] = keys.get(k, 0) + 1
        fields = sorted(keys, key=lambda k: (-keys[k], k))[:60]
    else:
        delim = _csv_delim(lines)
        sys_hits = sum(1 for ln in lines if _SYSLOG_RE.match(ln))
        kv_hits = [len(_KV_RE.findall(ln)) for ln in lines]
        if delim and len(lines) >= 2 and not any(kv_hits[1:3]):
            fmt = "csv"
            header = [h.strip().strip('"') for h in lines[0].split(delim)]
            fields = header if all(re.match(r"^[A-Za-z_][\w .-]*$", h) for h in header) else \
                [f"col{i + 1}" for i in range(len(header))]
            extra = {"delimiter": delim, "header_present": fields != [f"col{i + 1}" for i in range(len(header))]}
        elif sys_hits >= len(lines) * 0.6:
            fmt = "syslog"
            m = _SYSLOG_RE.match(next(ln for ln in lines if _SYSLOG_RE.match(ln)))
            extra = {"host": m.group(1), "program": m.group(2)}
            kv: dict[str, int] = {}
            for ln in lines:
                for k, _v in _KV_RE.findall(ln):
                    kv[k] = kv.get(k, 0) + 1
            fields = ["host", "program"] + sorted(kv, key=lambda k: (-kv[k], k))[:40]
        elif sum(1 for n in kv_hits if n >= 2) >= len(lines) * 0.6:
            fmt = "kv"
            kv = {}
            for ln in lines:
                for k, _v in _KV_RE.findall(ln):
                    kv[k] = kv.get(k, 0) + 1
            fields = sorted(kv, key=lambda k: (-kv[k], k))[:60]
        else:
            # 多行判定：以时间戳开头的行占比明显低于总行数 → 一条事件跨多行
            ts = detect_timestamp(lines)
            if ts and 0 < ts["hits"] < len(lines[:50]) * 0.5 and ts["prefix"].strip() == "":
                fmt = "multiline"
            else:
                fmt = "text"
    ts = detect_timestamp(lines)
    return {
        "format": fmt,
        "line_count": len(lines),
        "fields": fields,
        "timestamp": ts,
        "multiline": fmt == "multiline",
        "sample_lines": lines[:5],
        **extra,
    }


# ---------------------------------------------------------------------------
# spec → conf
# ---------------------------------------------------------------------------
# The only keys Apply writes: what the generator can produce. Anything else in the
# (editable) text is refused; props.conf also has keys that run commands
# (unarchive_cmd) or drop and re-route events (TRANSFORMS-*).
_PROPS_KEYS = frozenset({
    "TIME_PREFIX", "TIME_FORMAT", "MAX_TIMESTAMP_LOOKAHEAD", "TZ", "TIMESTAMP_FIELDS",
    "MAX_DAYS_AGO", "MAX_DAYS_HENCE", "SHOULD_LINEMERGE", "LINE_BREAKER", "BREAK_ONLY_BEFORE",
    "BREAK_ONLY_BEFORE_DATE", "MUST_BREAK_AFTER", "MAX_EVENTS", "TRUNCATE", "EVENT_BREAKER",
    "EVENT_BREAKER_ENABLE", "CHARSET", "KV_MODE", "AUTO_KV_JSON", "INDEXED_EXTRACTIONS",
    "FIELD_DELIMITER", "FIELD_QUOTE", "FIELD_NAMES", "HEADER_FIELD_LINE_NUMBER",
    "HEADER_FIELD_DELIMITER", "HEADER_FIELD_QUOTE", "PREAMBLE_REGEX",
})
_PROPS_CLASS_KEY = re.compile(r"(?:EXTRACT|EVAL|FIELDALIAS|REPORT)-\S+")
_TRANSFORMS_KEYS = frozenset({"DELIMS", "FIELDS"})


def normalize_spec(raw: dict, sourcetype: str) -> dict:
    """把 LLM 的输出收敛成固定形状；缺的补空，多的丢。"""
    raw = raw if isinstance(raw, dict) else {}
    props = {k: str(v) for k, v in (raw.get("props") or {}).items()
             if k in _PROPS_KEYS and v not in (None, "")}
    extractions = []
    for e in raw.get("extractions") or []:
        if not isinstance(e, dict) or not e.get("regex"):
            continue
        rx = str(e["regex"])
        try:
            # Splunk rex 写 (?<name>…)；Python 只认 (?P<name>…)，校验前转一下
            re.compile(re.sub(r"\(\?<(?=[A-Za-z_])", "(?P<", rx))
        except re.error:
            continue
        names = re.findall(r"\(\?P?<([A-Za-z_]\w*)>", rx)
        if not names:
            continue
        source = str(e.get("source_field") or "_raw")
        if not re.fullmatch(r"[A-Za-z_][\w.]*", source):  # goes into the dry-run SPL and props.conf
            continue
        extractions.append({"name": re.sub(r"\W+", "_", str(e.get("name") or names[0]))[:40],
                            "regex": rx, "fields": names,
                            "source_field": source})
    evals = [{"field": str(v["field"]), "expr": str(v["expr"])}
             for v in (raw.get("evals") or [])
             if isinstance(v, dict) and v.get("field") and v.get("expr")
             and re.match(r"^[A-Za-z_]\w*$", str(v["field"]))]
    cim = raw.get("cim") if isinstance(raw.get("cim"), dict) else {}
    model = str(cim.get("model") or "")
    mapping = {str(k): str(v) for k, v in (cim.get("mapping") or {}).items() if k and v}
    return {
        "sourcetype": sourcetype,
        "format": str(raw.get("format") or ""),
        "props": props,
        "extractions": extractions,
        "evals": evals,
        "cim": {"model": model if model in CIM_MIN_FIELDS else "", "mapping": mapping},
        "notes": str(raw.get("notes") or ""),
        "confidence": str(raw.get("confidence") or ""),
    }


def _quote_conf_value(v: str) -> str:
    return v.replace("\n", "\\n")


def render_props(spec: dict) -> str:
    """spec → props.conf 文本。CIM 映射 = 目标字段 ≠ 源字段时加 FIELDALIAS。"""
    st = spec["sourcetype"]
    lines = [f"[{st}]"]
    for k in sorted(spec["props"]):
        lines.append(f"{k} = {_quote_conf_value(spec['props'][k])}")
    for e in spec["extractions"]:
        src = "" if e["source_field"] == "_raw" else f" in {e['source_field']}"
        lines.append(f"EXTRACT-{e['name']} = {_quote_conf_value(e['regex'])}{src}")
    for v in spec["evals"]:
        lines.append(f"EVAL-{v['field']} = {_quote_conf_value(v['expr'])}")
    aliases = [f"{src} AS {cim}" for cim, src in sorted(spec["cim"]["mapping"].items()) if src != cim]
    if aliases:
        lines.append(f"FIELDALIAS-cim = {' '.join(aliases)}")
    return "\n".join(lines) + "\n"


def render_transforms(spec: dict) -> str:
    """现阶段所有抽取都走 EXTRACT-（inline），transforms.conf 只在需要
    REPORT- / 分隔符抽取时才有内容：csv 格式给一条 DELIMS 定义。"""
    if spec.get("format") != "csv" or not spec.get("props", {}).get("REPORT-fields"):
        return ""
    st = spec["sourcetype"]
    fields = spec["props"].get("_csv_fields") or ""
    delim = spec["props"].get("_csv_delim") or ","
    return f"[{st}_fields]\nDELIMS = \"{delim}\"\nFIELDS = {fields}\n"


# ---------------------------------------------------------------------------
# dryrun
# ---------------------------------------------------------------------------
def spec_from_props(props_text: str, spec: dict) -> dict:
    """Re-derive the dry-run parts of `spec` from the props.conf text the user
    may have edited. Dry-run used to test the generated spec while Apply wrote
    the edited text, so the coverage shown was not what got written.

    Reads the sourcetype's stanza (else the first one): EXTRACT-<name> =
    <regex> [in <field>], EVAL-<field> = <expr>, FIELDALIAS-* = src AS dst ...
    The CIM model stays the spec's; anything unparseable is skipped."""
    p = _parser()
    try:
        p.read_string(props_text or "")
    except Exception:  # noqa: BLE001 - malformed text: keep the generated spec
        return spec
    secs = p.sections()
    if not secs:
        return spec
    sec = spec.get("sourcetype") if spec.get("sourcetype") in secs else secs[0]
    raw = {"props": {}, "extractions": [], "evals": [],
           "cim": {"model": spec["cim"]["model"], "mapping": {}}}
    mapping = raw["cim"]["mapping"]
    for k, v in p.items(sec):
        v = (v or "").strip()
        if k.startswith("EXTRACT-"):
            m = re.match(r"^(.*?)(?:\s+in\s+([A-Za-z_][\w.]*))?$", v)
            raw["extractions"].append({"name": k[8:], "regex": m.group(1), "source_field": m.group(2) or "_raw"})
        elif k.startswith("EVAL-"):
            raw["evals"].append({"field": k[5:], "expr": v})
        elif k.startswith("FIELDALIAS-"):
            for src, dst in re.findall(r"([\w.]+)\s+AS\s+([\w.]+)", v, flags=re.I):
                mapping[dst] = src
        else:
            raw["props"][k] = v
    # CIM fields the spec maps to themselves (native fields) carry no alias line.
    for cim, src in spec["cim"]["mapping"].items():
        if src == cim:
            mapping.setdefault(cim, src)
    out = normalize_spec(raw, spec.get("sourcetype") or sec)
    for k in ("format", "notes", "confidence"):
        out[k] = spec.get(k, out[k])
    return out


def _spl_quote(rx: str) -> str:
    return rx.replace("\\", "\\\\").replace('"', '\\"')


def dryrun_spl(index: str, sourcetype: str, spec: dict, sample_size: int = 1000) -> tuple[str, list[str]]:
    """拼只读 SPL：抽取 + eval 后 stats 每个字段的非空计数。返回 (spl, 字段列表)。"""
    fields: list[str] = []
    parts = [f'search index="{index}" sourcetype="{sourcetype}" | head {int(sample_size)}']
    for e in spec["extractions"]:
        parts.append(f'rex field={e["source_field"]} "{_spl_quote(e["regex"])}"')
        fields.extend(f for f in e["fields"] if f not in fields)
    for v in spec["evals"]:
        parts.append(f'eval {v["field"]}={v["expr"]}')
        if v["field"] not in fields:
            fields.append(v["field"])
    # CIM 目标字段都计数：src≠cim 的先 coalesce 过来；src==cim 的（KV_MODE / 索引时
    # 已有的原生字段）直接数 —— 否则 kv 日志里本来就有的 action / bytes 会被误报缺失。
    for cim, src in spec["cim"]["mapping"].items():
        if not re.match(r"^[A-Za-z_]\w*$", cim):
            continue
        if src != cim and re.match(r"^[A-Za-z_][\w.]*$", src):
            parts.append(f"eval {cim}=coalesce({cim}, '{src}')")
        if cim not in fields:
            fields.append(cim)
    # count = 抽取率；first = 给界面看的样例（一个就够，多了要脱敏也要占屏）
    counts = ", ".join(f'count({f}) as "{f}", first({f}) as "_s_{f}"' for f in fields)
    parts.append(f"stats count as _total{', ' + counts if counts else ''}")
    return " | ".join(parts), fields


def coverage_from_rows(rows: list[dict], fields: list[str]) -> dict:
    row = rows[0] if rows else {}
    total = int(float(row.get("_total") or 0))
    per = []
    for f in fields:
        n = int(float(row.get(f) or 0))
        per.append({"field": f, "extracted": n, "ratio": round(n / total, 3) if total else 0.0,
                    "sample": str(row.get(f"_s_{f}") or "")[:80]})
    covered = [p for p in per if p["ratio"] >= 0.9]
    return {"total": total, "fields": per,
            "overall": round(sum(p["ratio"] for p in per) / len(per), 3) if per else 0.0,
            "covered": len(covered), "field_count": len(per)}


def cim_check(spec: dict, coverage: dict, required: list[str] | None = None) -> dict:
    model = spec["cim"]["model"]
    if not model:
        return {"model": "", "required": [], "mapped": [], "missing": []}
    req = required or CIM_MIN_FIELDS.get(model, [])
    ratio = {p["field"]: p["ratio"] for p in coverage.get("fields", [])}
    mapping = spec["cim"]["mapping"]
    mapped, missing = [], []
    for f in req:
        src = mapping.get(f, f if f in ratio else "")
        r = ratio.get(f, ratio.get(src, None))
        if src and r is not None and r > 0:
            mapped.append({"field": f, "source": src, "ratio": r})
        else:
            missing.append(f)
    return {"model": model, "required": req, "mapped": mapped, "missing": missing}


# ---------------------------------------------------------------------------
# apply / rollback (file IO, no splunk import)
# ---------------------------------------------------------------------------
_APP_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _parser() -> RawConfigParser:
    p = RawConfigParser(allow_no_value=True, strict=False, interpolation=None, delimiters=("=",),
                        comment_prefixes=("#",), inline_comment_prefixes=None)
    p.optionxform = str  # Splunk 键区分大小写（EXTRACT-x vs extract-x）
    return p


def check_conf(name: str, new_text: str) -> None:
    """Refuse text with a key outside the allowlist. A value spanning lines is
    refused too: merge_stanzas would write its second line at column 0, where
    Splunk reads it as a key of its own."""
    p = _parser()
    p.read_string(new_text or "")
    bad = []
    for sec in p.sections():
        for k, v in p.items(sec):
            known = k in _TRANSFORMS_KEYS if name == "transforms" else \
                k in _PROPS_KEYS or _PROPS_CLASS_KEY.fullmatch(k)
            if not known or v is None or any(len(s.splitlines()) > 1 for s in (sec, k, v)):
                bad.append(k)
    if bad:
        raise CodedValueError("onboard_key_not_allowed", conf=f"{name}.conf", keys=", ".join(bad)[:300])


def merge_stanzas(existing_text: str, new_text: str) -> str:
    """把 new_text 里的 stanza 合进 existing_text（同名 stanza 整段替换，其它保留）。"""
    cur, new = _parser(), _parser()
    cur.read_string(existing_text or "")
    new.read_string(new_text or "")
    for sec in new.sections():
        if cur.has_section(sec):
            cur.remove_section(sec)
        cur.add_section(sec)
        for k, v in new.items(sec):
            cur.set(sec, k, v)
    out = []
    for sec in cur.sections():
        out.append(f"[{sec}]")
        for k, v in cur.items(sec):
            out.append(f"{k} = {v}" if v is not None else k)
        out.append("")
    return "\n".join(out)


_CREATED_MARK = ".created-by-copilot"


def apply_conf(app_dir: str, name: str, new_text: str) -> dict:
    """写 <app_dir>/local/<name>.conf，先备份成 <name>.conf.bak-<ts>。返回 {path, backup}。"""
    if name not in ("props", "transforms"):
        raise ValueError("only props/transforms")
    check_conf(name, new_text)
    local = os.path.join(app_dir, "local")
    os.makedirs(local, exist_ok=True)
    path = os.path.join(local, f"{name}.conf")
    backup = ""
    existing = ""
    if os.path.exists(path):
        backup = f"{path}.bak-{int(time.time())}"
        shutil.copy2(path, backup)
        with open(path, encoding="utf8") as fh:
            existing = fh.read()
    else:
        # No file to back up: leave a marker so rollback knows THIS product
        # created the file and may delete it. Without the marker, rollback of
        # a name we never wrote (e.g. transforms when only props was
        # generated) used to delete the customer's own conf.
        with open(path + _CREATED_MARK, "w", encoding="utf8") as fh:
            fh.write(str(int(time.time())))
    merged = merge_stanzas(existing, new_text)
    with open(path, "w", encoding="utf8", newline="\n") as fh:
        fh.write(merged)
    return {"path": path, "backup": backup}


_APPLY_LOG = ".copilot-apply-log.json"


def record_apply(app_dir: str, names: list[str]) -> None:
    """Remember which files one Apply wrote, newest last, so Rollback undoes
    exactly that Apply. Without it, rolling back an Apply that wrote only
    props.conf also restored an older transforms.conf backup."""
    path = os.path.join(app_dir, "local", _APPLY_LOG)
    log = _read_apply_log(path)
    log.append(list(names))
    with open(path, "w", encoding="utf8") as fh:
        json.dump(log[-50:], fh)


def pop_apply(app_dir: str) -> list[str] | None:
    """The files the last Apply wrote (and forget it), or None when there is no
    record (an Apply from before 2.0.19): the caller then rolls back both."""
    path = os.path.join(app_dir, "local", _APPLY_LOG)
    log = _read_apply_log(path)
    if not log:
        return None
    last = [n for n in log.pop() if n in ("props", "transforms")]
    with open(path, "w", encoding="utf8") as fh:
        json.dump(log, fh)
    return last


def _read_apply_log(path: str) -> list:
    try:
        with open(path, encoding="utf8") as fh:
            log = json.load(fh)
        return log if isinstance(log, list) else []
    except (OSError, ValueError):
        return []


def rollback_conf(app_dir: str, name: str) -> dict:
    """用最新的 .bak-<ts> 覆盖回去；没有备份时删掉本产品写的文件视为还原。"""
    local = os.path.join(app_dir, "local")
    path = os.path.join(local, f"{name}.conf")
    baks = sorted(f for f in os.listdir(local) if f.startswith(f"{name}.conf.bak-")) if os.path.isdir(local) else []
    if baks:
        src = os.path.join(local, baks[-1])
        shutil.copy2(src, path)
        os.remove(src)
        return {"path": path, "restored_from": src}
    mark = path + _CREATED_MARK
    if os.path.exists(mark):
        os.remove(mark)
        if os.path.exists(path):
            os.remove(path)
        return {"path": path, "restored_from": "", "removed": True}
    # No backup and no marker → we never touched this file; leave it alone.
    return {"path": path, "restored_from": "", "removed": False}


def safe_app_name(name: str) -> bool:
    return bool(_APP_NAME_RE.match(name or ""))


# ---------------------------------------------------------------------------
def demo() -> None:
    kv = "\n".join(f"2026-09-18 10:00:{i:02d} action=allowed src=10.0.0.{i} dest=10.1.1.1 dest_port=443 bytes={i * 10}"
                   for i in range(5))
    a = analyze(kv)
    assert a["format"] == "kv" and "src" in a["fields"] and a["timestamp"]["time_format"] == "%Y-%m-%d %H:%M:%S", a
    js = "\n".join(json.dumps({"ts": "2026-09-18T10:00:00Z", "user": f"u{i}", "meta": {"ip": "1.2.3.4"}}) for i in range(4))
    assert analyze(js)["format"] == "json" and "meta.ip" in analyze(js)["fields"]
    sl = "\n".join(f"Sep 18 10:00:{i:02d} web01 sshd[123]: Failed password for root from 10.0.0.5 port 22 ssh2" for i in range(4))
    assert analyze(sl)["format"] == "syslog" and analyze(sl)["program"] == "sshd"
    csv = "ts,user,action\n2026-09-18 10:00:00,alice,login\n2026-09-18 10:00:01,bob,logout"
    assert analyze(csv)["format"] == "csv" and analyze(csv)["fields"] == ["ts", "user", "action"]
    assert analyze("")["format"] == "empty"

    spec = normalize_spec({
        "props": {"TIME_FORMAT": "%Y-%m-%d %H:%M:%S", "SHOULD_LINEMERGE": "false", "bad key": "x"},
        "extractions": [{"name": "fw", "regex": r"src=(?<src>\S+) dest=(?<dest>\S+)"}, {"regex": "(broken"}],
        "evals": [{"field": "action", "expr": "if(action==\"allowed\",\"allowed\",\"blocked\")"}],
        "cim": {"model": "Network_Traffic", "mapping": {"src": "src", "dest": "dest", "transport": "proto"}},
    }, "fw:demo")
    assert len(spec["extractions"]) == 1 and "bad key" not in spec["props"]
    props = render_props(spec)
    assert "[fw:demo]" in props and "EXTRACT-fw = src=(?<src>" in props and "FIELDALIAS-cim = proto AS transport" in props
    spl, fields = dryrun_spl("rst_demo", "fw:demo", spec)
    assert spl.startswith('search index="rst_demo"') and "rex field=_raw" in spl and "stats count as _total" in spl
    assert fields[:2] == ["src", "dest"] and "transport" in fields
    cov = coverage_from_rows([{"_total": "100", "src": "95", "_s_src": "10.0.0.1", "dest": "100", "action": "0", "transport": "40"}], fields)
    assert cov["total"] == 100 and cov["covered"] == 2 and cov["fields"][0]["sample"] == "10.0.0.1"
    cc = cim_check(spec, cov)
    assert "bytes" in cc["missing"] and any(m["field"] == "src" for m in cc["mapped"])

    import tempfile

    def _read(path):
        with open(path, encoding="utf8") as fh:
            return fh.read()

    with tempfile.TemporaryDirectory() as d:
        r1 = apply_conf(d, "props", "[a]\nTZ = UTC\n")
        assert r1["backup"] == "" and os.path.exists(r1["path"])
        r2 = apply_conf(d, "props", "[fw:demo]\nEXTRACT-fw = a=(?<a>\\d+)\n")
        text = _read(r2["path"])
        assert "[a]" in text and "[fw:demo]" in text and r2["backup"]
        r3 = apply_conf(d, "props", "[a]\nTZ = GMT\n")
        assert "TZ = GMT" in _read(r3["path"])
        rb = rollback_conf(d, "props")
        assert rb["restored_from"] and "TZ = UTC" in _read(rb["path"])
    assert safe_app_name("search") and not safe_app_name("../etc")
    print("copilot_onboard demo ok")


if __name__ == "__main__":
    demo()
