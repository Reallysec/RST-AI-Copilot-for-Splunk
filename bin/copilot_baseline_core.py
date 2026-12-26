# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""基线巡检的纯核心 —— 领域类型 + 判据 operator + 规则校验。

从 Elastic 姊妹版 baseline/{schema,operators,rule_input}.py 近乎逐字港到 Splunk。
三者紧耦合（operators/rule_input 都吃 schema 常量），合成一个模块 = 一个离线自检。
无 Splunk 依赖 —— `python copilot_baseline_core.py` 离线跑 demo()。

数据源在 Splunk 侧从 osquery→index 改成 CIM/Endpoint datamodel via tstats（见 P3-2
field_detect/query_builder），但纯核心只认「行 = 列名→值」这一形状，与数据源无关，
所以判定语义原样保留。collect_query 仍存为字符串（P3-2 由 field_detect 重写其语义）。
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from copilot_coded import CodedValueError

# ============================================================================
# schema —— verdict / operator 枚举 + 领域类型（不可变）
# ============================================================================

# ---- verdict 枚举（写入 copilot_baseline_results.verdict）----
VERDICT_PASS = "pass"
VERDICT_FAIL = "fail"
VERDICT_ERROR = "error"
VERDICT_MANUAL = "manual_review"
VERDICTS = frozenset({VERDICT_PASS, VERDICT_FAIL, VERDICT_ERROR, VERDICT_MANUAL})

# ---- operator 枚举（judge.operator）----
OP_EXPECT_EMPTY = "expect_empty"
OP_EXPECT_NONEMPTY = "expect_nonempty"
OP_EQUALS = "equals"
OP_NOT_EQUALS = "not_equals"
OP_GTE = "gte"
OP_LTE = "lte"
OP_MANUAL = "manual_review"
# eol：OS 版本 EOL 自动判定。语义需外查本地 eol-catalog（非纯函数），
# 由 engine 单开分支调 copilot_baseline eol 模块，不塞进纯函数 evaluate（保持其纯净）。
OP_EOL = "eol"
OPERATORS = frozenset(
    {OP_EXPECT_EMPTY, OP_EXPECT_NONEMPTY, OP_EQUALS, OP_NOT_EQUALS, OP_GTE, OP_LTE, OP_MANUAL, OP_EOL}
)

# on_missing 只允许这几种落点（equals/gte/lte/not_equals 取不到值时的兜底 verdict）。
ON_MISSING_ALLOWED = frozenset({VERDICT_PASS, VERDICT_FAIL, VERDICT_ERROR})


@dataclass(frozen=True)
class Judge:
    """判据。operator 决定语义；field/expected 仅 equals 系用；on_missing 兜底。"""
    operator: str
    field: str | None = None
    expected: str | None = None
    on_missing: str = VERDICT_ERROR

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "Judge":
        on_missing = str(d.get("on_missing") or VERDICT_ERROR)
        if on_missing not in ON_MISSING_ALLOWED:
            on_missing = VERDICT_ERROR
        return Judge(
            operator=str(d.get("operator") or ""),
            field=(str(d["field"]) if d.get("field") is not None else None),
            expected=(str(d["expected"]) if d.get("expected") is not None else None),
            on_missing=on_missing,
        )

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"operator": self.operator, "on_missing": self.on_missing}
        if self.field is not None:
            out["field"] = self.field
        if self.expected is not None:
            out["expected"] = self.expected
        return out


@dataclass(frozen=True)
class Rule:
    """一条基线规则（对应 copilot_baseline_rules 一个 doc）。"""
    rule_id: str
    title: str
    category: str
    platform: str
    severity: str
    judge: Judge
    collect_query: str
    coverage_query: str = ""   # 可选：覆盖探针 SPL（判断主机是否上报了该数据源）。空=不启用覆盖门
    query_name: str = ""       # 采集查询名（关联键）；默认 = rule_id
    standard_refs: tuple[str, ...] = ()
    remediation_template: str = ""
    depends_on: str | None = None
    enabled: bool = True

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "Rule":
        refs = d.get("standard_refs") or []
        if isinstance(refs, str):
            refs = [refs]
        collect = d.get("collect") or {}
        return Rule(
            rule_id=str(d["rule_id"]),
            title=str(d.get("title") or ""),
            category=str(d.get("category") or ""),
            platform=str(d.get("platform") or ""),
            severity=str(d.get("severity") or "medium"),
            judge=Judge.from_dict(d.get("judge") or {}),
            collect_query=str(collect.get("query") or ""),
            coverage_query=str(collect.get("coverage_query") or ""),
            query_name=str(collect.get("query_name") or d["rule_id"]),
            standard_refs=tuple(str(r) for r in refs),
            remediation_template=str(d.get("remediation_template") or ""),
            depends_on=(str(d["depends_on"]) if d.get("depends_on") else None),
            enabled=bool(d.get("enabled", True)),
        )


@dataclass(frozen=True)
class Result:
    """一条判定结果（对应 copilot_baseline_results 一个 doc）。"""
    run_id: str
    rule_id: str
    title: str
    category: str
    severity: str
    host: str
    verdict: str
    actual: str
    expected: str
    checked_at: str
    standard_refs: tuple[str, ...] = ()
    agent_id: str | None = None
    evidence: str = ""
    remediation: str = ""

    def as_doc(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "host": self.host,
            "agent_id": self.agent_id,
            "verdict": self.verdict,
            "actual": self.actual,
            "expected": self.expected,
            "standard_refs": list(self.standard_refs),
            "evidence": self.evidence,
            "remediation": self.remediation,
            "checked_at": self.checked_at,
        }


# ============================================================================
# operators —— 纯函数判据比对（判定引擎核心）
# ============================================================================
# 输入 judge dict + rows(list[dict])，输出 verdict 字符串。无副作用、确定性 ——
# 同输入必同输出，便于合规报告审计与复现。


def evaluate(judge: dict[str, Any], rows: list[dict[str, Any]]) -> str:
    """按 operator 比对，返回 verdict。"""
    op = (judge or {}).get("operator")
    if not op:
        return VERDICT_ERROR

    rows = rows or []

    if op == OP_MANUAL:
        return VERDICT_MANUAL
    if op == OP_EXPECT_EMPTY:
        return VERDICT_PASS if len(rows) == 0 else VERDICT_FAIL
    if op == OP_EXPECT_NONEMPTY:
        return VERDICT_PASS if len(rows) >= 1 else VERDICT_FAIL
    if op in (OP_EQUALS, OP_NOT_EQUALS, OP_GTE, OP_LTE):
        return _evaluate_field_op(op, judge, rows)

    return VERDICT_ERROR


def _on_missing(judge: dict[str, Any]) -> str:
    v = (judge or {}).get("on_missing") or VERDICT_ERROR
    return v if v in ON_MISSING_ALLOWED else VERDICT_ERROR


def _first_value(judge: dict[str, Any], rows: list[dict[str, Any]]) -> tuple[bool, Any]:
    """取第一行的 judge.field 值。equals 系语义针对单值查询，取首行即可。
    返回 (found, value)。"""
    field = (judge or {}).get("field")
    if not field or not rows:
        return False, None
    row = rows[0]
    if field not in row:
        return False, None
    return True, row[field]


def _evaluate_field_op(op: str, judge: dict[str, Any], rows: list[dict[str, Any]]) -> str:
    found, value = _first_value(judge, rows)
    if not found:
        # 没有可比对的值（无行 / 行里没这个字段）→ 用 on_missing 兜底。
        return _on_missing(judge)

    expected = (judge or {}).get("expected")

    if op == OP_EQUALS:
        return VERDICT_PASS if str(value) == str(expected) else VERDICT_FAIL
    if op == OP_NOT_EQUALS:
        return VERDICT_PASS if str(value) != str(expected) else VERDICT_FAIL

    # gte / lte 需数值比较 —— 任一侧非数值 = error（判据/数据坏了，别静默当 fail）。
    try:
        lhs = float(str(value))
        rhs = float(str(expected))
    except (TypeError, ValueError):
        return VERDICT_ERROR
    if op == OP_GTE:
        return VERDICT_PASS if lhs >= rhs else VERDICT_FAIL
    return VERDICT_PASS if lhs <= rhs else VERDICT_FAIL  # OP_LTE


# Rules written before 2.0.21 (the bundled CIS pack and the authoring guide's
# examples) grouped by `Endpoint.dest`. The Splunk CIM Endpoint model has no
# `Endpoint` object: Ports / Services / Processes / Filesystem / Registry are
# its root datasets, so the host field is `Ports.dest` etc. and those searches
# returned nothing. The OS end-of-life rule read `All_Inventory.os`, which lives
# on the OS child (`All_Inventory.OS.os`), and named the child as the dataset,
# which an unaccelerated model refuses. Stored rules are rewritten on read, so
# installs that imported the old pack work without re-importing.
_ENDPOINT_DS = re.compile(r"datamodel\s*=\s*\"?Endpoint\.(Ports|Services|Processes|Filesystem|Registry)\b")
_LEGACY_OS_DS = "datamodel=Compute_Inventory.All_Inventory.OS "


def normalize_cim_query(spl: str) -> str:
    """The same search with the pre-2.0.21 CIM field paths corrected; unchanged otherwise."""
    if not spl:
        return spl
    m = _ENDPOINT_DS.search(spl)
    if m and "Endpoint.dest" in spl:
        spl = spl.replace("Endpoint.dest", f"{m.group(1)}.dest")
    if _LEGACY_OS_DS in spl:
        spl = spl.replace(_LEGACY_OS_DS, "datamodel=Compute_Inventory.All_Inventory where nodename=All_Inventory.OS ")
        spl = spl.replace("All_Inventory.os)", "All_Inventory.OS.os)")
    return spl


def summarize_actual(judge: dict[str, Any], rows: list[dict[str, Any]]) -> str:
    """把「实际观测」压成一句写进 results.actual，供报告展示。

    - empty/nonempty/manual: 报命中行数
    - equals 系: 报 field=值（取不到报 <缺失>）
    """
    op = (judge or {}).get("operator")
    rows = rows or []
    if op in (OP_EQUALS, OP_NOT_EQUALS, OP_GTE, OP_LTE):
        field = (judge or {}).get("field") or "?"
        found, value = _first_value(judge, rows)
        return f"{field}={value}" if found else f"{field}=<缺失>"
    return f"{len(rows)} 行"


# ============================================================================
# rule_input —— 入库前校验规则（纯，无 I/O）
# ============================================================================
# 引擎下一轮 load_enabled_rules 就会拿这条规则去驱动真实安全判定，脏输入危害大，
# 从严校验。首个问题即 raise ValueError（面向用户的中文消息）。

_RULE_ID_RE = re.compile(r"[A-Za-z0-9._-]{3,64}")
_SEVERITIES = frozenset({"low", "medium", "high", "critical"})
# 需要比对一个期望值的 operator
_NEEDS_EXPECTED = frozenset({OP_EQUALS, OP_NOT_EQUALS, OP_GTE, OP_LTE})
# 需要读取某一列的 operator
_NEEDS_FIELD = frozenset(
    {OP_EQUALS, OP_NOT_EQUALS, OP_GTE, OP_LTE, OP_EXPECT_EMPTY, OP_EXPECT_NONEMPTY}
)


def require_read_only(query: str) -> None:
    """Rules run in whoever starts the patrol's session, or splunk-system-user's
    on the schedule: only read-only SPL may be stored or dispatched."""
    from copilot_toolguard import is_read_only
    ok, reason = is_read_only(query)
    if not ok:
        raise CodedValueError("baseline_query_not_read_only", reason=reason)


def validate_rule_payload(d: dict[str, Any]) -> Rule:
    if not isinstance(d, dict):
        raise CodedValueError("baseline_body_not_object")

    rid = str(d.get("rule_id") or "").strip()
    if not _RULE_ID_RE.fullmatch(rid):
        raise CodedValueError("baseline_rule_id_invalid")

    if not str(d.get("title") or "").strip():
        raise CodedValueError("baseline_title_required")

    sev = str(d.get("severity") or "medium").strip().lower()
    if sev not in _SEVERITIES:
        raise CodedValueError("baseline_severity_invalid", severity=repr(sev), choices=str(sorted(_SEVERITIES)))

    judge = d.get("judge")
    if not isinstance(judge, dict):
        raise CodedValueError("baseline_judge_missing")
    op = str(judge.get("operator") or "").strip()
    if op not in OPERATORS:
        raise CodedValueError("baseline_operator_invalid", operator=repr(op), choices=str(sorted(OPERATORS)))

    collect = d.get("collect")
    query = ""
    if isinstance(collect, dict):
        query = str(collect.get("query") or "").strip()
    # 每个数据驱动的 operator 都要一条采集查询取行；仅纯 manual_review 可省（人工裁定）。
    if op != OP_MANUAL and not query:
        raise CodedValueError("baseline_query_required")

    if op in _NEEDS_FIELD and not str(judge.get("field") or "").strip():
        raise CodedValueError("baseline_field_required", operator=op)
    if op in _NEEDS_EXPECTED and not str(judge.get("expected") or "").strip():
        raise CodedValueError("baseline_expected_required", operator=op)
    if op == OP_EOL and not query:
        raise CodedValueError("baseline_eol_query_required")
    for q in (query, str(collect.get("coverage_query") or "").strip() if isinstance(collect, dict) else ""):
        if q:
            require_read_only(q)

    # 最终整形 + on_missing 校验交给领域模型。
    try:
        rule = Rule.from_dict({**d, "severity": sev})
    except Exception as e:  # noqa: BLE001
        raise CodedValueError("baseline_rule_invalid", reason=str(e)) from e
    return rule


# ============================================================================
# 离线自检
# ============================================================================
def demo() -> None:
    # ---- schema roundtrip ----
    j = Judge.from_dict({"operator": OP_EQUALS, "field": "f", "expected": "1", "on_missing": "fail"})
    assert j.as_dict() == {"operator": "equals", "on_missing": "fail", "field": "f", "expected": "1"}
    # on_missing 非法 → 兜底 error
    assert Judge.from_dict({"operator": OP_GTE, "on_missing": "nonsense"}).on_missing == VERDICT_ERROR
    # field/expected 缺省不出现在 as_dict
    assert Judge.from_dict({"operator": OP_MANUAL}).as_dict() == {"operator": "manual_review", "on_missing": "error"}

    r = Rule.from_dict({"rule_id": "R-1", "title": "T", "judge": {"operator": OP_EXPECT_EMPTY, "field": "x"},
                        "collect": {"query": "search ..."}})
    assert r.query_name == "R-1"            # 默认 = rule_id
    assert r.severity == "medium" and r.enabled is True and r.coverage_query == ""
    rc = Rule.from_dict({"rule_id": "R-cov", "title": "T", "judge": {"operator": OP_EXPECT_EMPTY, "field": "x"},
                         "collect": {"query": "q", "coverage_query": "| tstats count ... by dest"}})
    assert rc.coverage_query == "| tstats count ... by dest"
    r2 = Rule.from_dict({"rule_id": "R-2", "judge": {"operator": OP_MANUAL},
                         "collect": {"query_name": "qn"}, "standard_refs": "CIS-1", "enabled": False})
    assert r2.query_name == "qn" and r2.standard_refs == ("CIS-1",) and r2.enabled is False

    res = Result(run_id="run", rule_id="R-1", title="T", category="c", severity="high",
                 host="h1", verdict=VERDICT_FAIL, actual="1 行", expected="", checked_at="2026-01-01T00:00:00Z")
    doc = res.as_doc()
    assert doc["verdict"] == "fail" and doc["standard_refs"] == [] and doc["agent_id"] is None

    # ---- operators ----
    assert evaluate({}, []) == VERDICT_ERROR                                   # 无 operator
    assert evaluate({"operator": OP_MANUAL}, [{"a": 1}]) == VERDICT_MANUAL
    assert evaluate({"operator": OP_EXPECT_EMPTY}, []) == VERDICT_PASS
    assert evaluate({"operator": OP_EXPECT_EMPTY}, [{"a": 1}]) == VERDICT_FAIL
    assert evaluate({"operator": OP_EXPECT_NONEMPTY}, [{"a": 1}]) == VERDICT_PASS
    assert evaluate({"operator": OP_EXPECT_NONEMPTY}, []) == VERDICT_FAIL
    eq = {"operator": OP_EQUALS, "field": "v", "expected": "on"}
    assert evaluate(eq, [{"v": "on"}]) == VERDICT_PASS
    assert evaluate(eq, [{"v": "off"}]) == VERDICT_FAIL
    ne = {"operator": OP_NOT_EQUALS, "field": "v", "expected": "root"}
    assert evaluate(ne, [{"v": "admin"}]) == VERDICT_PASS
    assert evaluate(ne, [{"v": "root"}]) == VERDICT_FAIL
    ge = {"operator": OP_GTE, "field": "n", "expected": "8"}
    assert evaluate(ge, [{"n": "12"}]) == VERDICT_PASS
    assert evaluate(ge, [{"n": "4"}]) == VERDICT_FAIL
    le = {"operator": OP_LTE, "field": "n", "expected": "90"}
    assert evaluate(le, [{"n": "30"}]) == VERDICT_PASS
    # 非数值 → error（不静默当 fail）
    assert evaluate(ge, [{"n": "abc"}]) == VERDICT_ERROR
    # 取不到值 → on_missing 兜底
    assert evaluate({"operator": OP_EQUALS, "field": "v", "expected": "1", "on_missing": VERDICT_FAIL}, []) == VERDICT_FAIL
    assert evaluate({"operator": OP_EQUALS, "field": "miss", "expected": "1"}, [{"v": "x"}]) == VERDICT_ERROR

    # summarize_actual
    assert summarize_actual(eq, [{"v": "on"}]) == "v=on"
    assert summarize_actual(eq, []) == "v=<缺失>"
    assert summarize_actual({"operator": OP_EXPECT_EMPTY}, [{"a": 1}, {"a": 2}]) == "2 行"

    # ---- rule_input 校验 ----
    ok = validate_rule_payload({"rule_id": "CIS-1.1", "title": "SSH root", "severity": "high",
                                "judge": {"operator": OP_EQUALS, "field": "v", "expected": "no"},
                                "collect": {"query": "search x"}})
    assert isinstance(ok, Rule) and ok.judge.operator == OP_EQUALS
    # manual 允许无 query
    assert validate_rule_payload({"rule_id": "M-1", "title": "人工", "judge": {"operator": OP_MANUAL}}).rule_id == "M-1"

    def _bad(payload, needle):
        try:
            validate_rule_payload(payload)
        except ValueError as e:
            assert needle in str(e), (needle, str(e))
            return
        raise AssertionError(f"应抛错: {needle}")

    _bad({"rule_id": "x"}, "rule_id")                                          # 太短
    _bad({"rule_id": "R-abc", "title": ""}, "title")                          # 空标题
    _bad({"rule_id": "R-abc", "title": "T", "severity": "boom",
          "judge": {"operator": OP_MANUAL}}, "severity")
    _bad({"rule_id": "R-abc", "title": "T", "judge": {"operator": "nope"}}, "operator 非法")
    _bad({"rule_id": "R-abc", "title": "T", "judge": {"operator": OP_EXPECT_EMPTY, "field": "x"}},
         "collect.query")                                                      # 数据 op 缺 query
    _bad({"rule_id": "R-abc", "title": "T", "judge": {"operator": OP_EQUALS, "expected": "1"},
          "collect": {"query": "q"}}, "judge.field")                           # equals 缺 field
    _bad({"rule_id": "R-abc", "title": "T", "judge": {"operator": OP_EQUALS, "field": "v"},
          "collect": {"query": "q"}}, "judge.expected")                        # equals 缺 expected
    _bad({"rule_id": "R-abc", "title": "T", "judge": {"operator": OP_EOL, "field": "os"}},
         "collect.query")                                                      # eol 缺 query（先被通用 query 校验拦下）

    print("copilot_baseline_core self-check OK")


if __name__ == "__main__":
    demo()
