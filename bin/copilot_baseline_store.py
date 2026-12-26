# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""基线三集合 + EOL catalog 的 KV 读写（Elastic store.py / eol_store.py 港到 Splunk KV）。

ES 三索引 baseline-rules/results/runs → KV copilot_baseline_rules/results/runs
（collections.conf 已声明）；eol-catalog → KV copilot_eol_catalog。所有函数吃一个
KVStore（copilot_kvstore.KVStore，调用方带 session key 构造），故本模块可用 fake KV
离线自检其查询/序列化逻辑 —— `python copilot_baseline_store.py` 跑 demo()。

KV 是扁平文档：规则的 judge/standard_refs 存成 JSON 串（collections.conf 声明为
string），collect 拆成 collect_query + query_name 两列，enabled 存 number。读回时
反序列化并经 Rule.from_dict 复原领域模型（与 operators/engine 共用同一形状）。
"""
from __future__ import annotations

import json
import logging
from typing import Any, Optional

from copilot_baseline_core import Result, Rule, normalize_cim_query

logger = logging.getLogger("rst.baseline.store")

RULES_COLL = "copilot_baseline_rules"
RESULTS_COLL = "copilot_baseline_results"
RUNS_COLL = "copilot_baseline_runs"
EOL_COLL = "copilot_eol_catalog"


# ---- rules 序列化 ----------------------------------------------------------

def rule_to_kv(r: Rule) -> dict[str, Any]:
    """Rule → 扁平 KV doc（_key = rule_id，幂等）。"""
    return {
        "_key": r.rule_id,
        "rule_id": r.rule_id,
        "title": r.title,
        "category": r.category,
        "platform": r.platform,
        "severity": r.severity,
        "judge": json.dumps(r.judge.as_dict(), ensure_ascii=False),
        "collect_query": r.collect_query,
        "coverage_query": r.coverage_query,
        "query_name": r.query_name,
        "standard_refs": json.dumps(list(r.standard_refs), ensure_ascii=False),
        "remediation_template": r.remediation_template,
        "depends_on": r.depends_on or "",
        "enabled": 1 if r.enabled else 0,
    }


def rule_from_kv(doc: dict[str, Any]) -> Rule:
    """扁平 KV doc → Rule（反序列化 judge/standard_refs，经 Rule.from_dict 复原）。"""
    def _loads(v, default):
        if isinstance(v, (dict, list)):
            return v
        try:
            return json.loads(v) if v else default
        except (TypeError, ValueError):
            return default
    return Rule.from_dict({
        "rule_id": doc.get("rule_id"),
        "title": doc.get("title"),
        "category": doc.get("category"),
        "platform": doc.get("platform"),
        "severity": doc.get("severity"),
        "judge": _loads(doc.get("judge"), {}),
        "collect": {"query": normalize_cim_query(doc.get("collect_query") or ""),
                    "query_name": doc.get("query_name") or "",
                    "coverage_query": normalize_cim_query(doc.get("coverage_query") or "")},
        "standard_refs": _loads(doc.get("standard_refs"), []),
        "remediation_template": doc.get("remediation_template"),
        "depends_on": doc.get("depends_on") or None,
        "enabled": bool(int(doc.get("enabled", 1) or 0)),
    })


def load_enabled_rules(kv, platform: Optional[str] = None) -> list[Rule]:
    """拉 enabled=1 的规则（可按平台过滤），供引擎判定。"""
    q: dict[str, Any] = {"enabled": 1}
    if platform:
        q["platform"] = platform
    rows = kv.query_all(RULES_COLL, query=q)
    out: list[Rule] = []
    for d in rows:
        try:
            out.append(rule_from_kv(d))
        except Exception as e:  # noqa: BLE001 — 一条坏规则不该毁掉整轮
            logger.warning("baseline_bad_rule_skipped", extra={"rule_id": d.get("rule_id"), "error": str(e)})
    return out


def list_all_rules(kv, platform: Optional[str] = None) -> list[dict[str, Any]]:
    """所有规则（含 disabled）的原始 KV doc，供规则库浏览/编辑。按 rule_id 排序。"""
    q = {"platform": platform} if platform else None
    try:
        rows = kv.query_all(RULES_COLL, query=q)
    except Exception:  # noqa: BLE001 — 集合可能尚空
        return []
    rows.sort(key=lambda d: str(d.get("rule_id") or ""))
    # The editor shows what the engine runs (see normalize_cim_query).
    for d in rows:
        for k in ("collect_query", "coverage_query"):
            if d.get(k):
                d[k] = normalize_cim_query(d[k])
    return rows


def upsert_rule(kv, r: Rule) -> None:
    """写入/更新一条规则（_key = rule_id，幂等）。引擎下一轮即读到。"""
    kv.batch_save(RULES_COLL, [rule_to_kv(r)])


def delete_rule(kv, rule_id: str) -> bool:
    """删除一条规则。不存在 → False。"""
    try:
        kv.delete(RULES_COLL, rule_id)
        return True
    except Exception:  # noqa: BLE001
        return False


# ---- results ---------------------------------------------------------------

def write_results(kv, run_id: str, results: list[Result]) -> int:
    """批量写判定结果（_key = run_id:rule_id:host，幂等）。返回写入条数。"""
    if not results:
        return 0
    docs = []
    for r in results:
        doc = r.as_doc()
        doc["_key"] = f"{run_id}:{r.rule_id}:{r.host}"
        docs.append(doc)
    kv.batch_save(RESULTS_COLL, docs)
    return len(docs)


def list_results(kv, run_id: Optional[str] = None, host: Optional[str] = None,
                 verdict: Optional[str] = None, size: int = 1000) -> list[dict[str, Any]]:
    """查判定结果（供前端结果页），按 checked_at 倒序。"""
    q: dict[str, Any] = {}
    if run_id:
        q["run_id"] = run_id
    if host:
        q["host"] = host
    if verdict:
        q["verdict"] = verdict
    return kv.query(RESULTS_COLL, query=q or None, sort="-checked_at",
                    limit=max(1, min(size, 5000)))


# ---- runs ------------------------------------------------------------------

def write_run(kv, summary: dict[str, Any]) -> None:
    """写批次汇总（_key = run_id，幂等）。"""
    doc = dict(summary)
    doc["_key"] = summary["run_id"]
    kv.batch_save(RUNS_COLL, [doc])


def list_runs(kv, size: int = 50) -> list[dict[str, Any]]:
    """历史批次汇总（最近优先）。

    KV 先按 finished_at 倒序取最近 500 条（kv_sort 把 `-finished_at` 译成 splunkd
    认的 `finished_at:-1`；以前这种写法被忽略，按存储顺序返回）。Python 再排一次：
    collections.conf 曾把 finished_at 声明成 number，那段时间写入的 run 没有这个字段，
    缺时间戳的排最后。report_agg.baseline_compliance 也用这里的 latest_run，两边一致。
    """
    size = max(1, min(size, 500))
    try:
        rows = kv.query(RUNS_COLL, query=None, sort="-finished_at", limit=500)
    except Exception:  # noqa: BLE001
        return []
    rows.sort(key=_finished_epoch, reverse=True)
    return rows[:size]


def _finished_epoch(run: dict[str, Any]) -> float:
    """finished_at as one comparable epoch: an ISO string or a number / numeric
    string (runs from when the field was typed number) alike; missing or
    unparseable sorts last. A str() key put every numeric value below every ISO
    one whatever its real time."""
    from datetime import timezone

    from copilot_time_anchor import parse_time
    t = parse_time(run.get("finished_at"))
    if t is None:
        return float("-inf")
    return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp()


def latest_run(kv) -> Optional[dict[str, Any]]:
    """最近一次批次汇总（供前端评分卡）。"""
    rows = list_runs(kv, size=1)
    return rows[0] if rows else None


# ---- eol catalog (eol_store.py 港) -----------------------------------------

def eol_lookup(kv, product: str, cycle: str) -> Optional[dict[str, Any]]:
    """查某产品某 cycle 的 EOL 记录（判定期只读本地 catalog）。命中返回 doc，否则 None。"""
    rows = kv.query(EOL_COLL, query={"product": product, "cycle": cycle}, limit=1)
    return rows[0] if rows else None


def eol_bulk_upsert(kv, docs: list[dict[str, Any]]) -> int:
    """批量 upsert catalog 记录（_key = product:cycle，幂等）。返回条数。

    eol 为 None 时剔除该字段（保持与 ES 版一致的稀疏落库）。
    """
    if not docs:
        return 0
    from copilot_baseline_eol import doc_id
    payload = []
    for d in docs:
        body = {k: v for k, v in d.items() if v is not None}
        body["_key"] = doc_id(d)
        payload.append(body)
    kv.batch_save(EOL_COLL, payload)
    return len(docs)


def eol_count(kv) -> int:
    """catalog 当前记录数（供同步脚本报告 / 判空）。"""
    try:
        return len(kv.query_all(EOL_COLL, query=None))
    except Exception:  # noqa: BLE001
        return 0


# ---- 离线自检 --------------------------------------------------------------
class _FakeKV:
    """内存 KV，覆盖 store 用到的方法（query/query_all/batch_save/delete）。"""
    def __init__(self):
        self.data: dict[str, dict[str, dict]] = {}

    def batch_save(self, coll, docs):
        c = self.data.setdefault(coll, {})
        for d in docs:
            c[d["_key"]] = dict(d)
        return []

    def insert_if_absent(self, coll, key, doc):
        c = self.data.setdefault(coll, {})
        if key in c:
            return False
        c[key] = dict(doc)
        return True

    def _match(self, doc, query):
        return all(doc.get(k) == v for k, v in (query or {}).items())

    def query(self, coll, query=None, sort=None, limit=200, skip=0, fields=None):
        rows = [dict(d) for d in self.data.get(coll, {}).values() if self._match(d, query)]
        if sort:
            key = sort.lstrip("-")
            rows.sort(key=lambda r: str(r.get(key) or ""), reverse=sort.startswith("-"))
        return rows[skip:skip + limit]

    def query_all(self, coll, query=None, sort=None):
        return self.query(coll, query=query, sort=sort, limit=100000)

    def delete(self, coll, key):
        c = self.data.get(coll, {})
        if key not in c:
            raise KeyError(key)
        del c[key]


def demo() -> None:
    from copilot_baseline_core import Judge

    kv = _FakeKV()

    # rules round-trip: Rule -> KV -> Rule
    r = Rule(rule_id="R-1", title="SSH root", category="ssh", platform="linux", severity="high",
             judge=Judge(operator="equals", field="v", expected="no", on_missing="fail"),
             collect_query="| tstats ...", coverage_query="| tstats count by dest", query_name="R-1",
             standard_refs=("CIS-1.1", "CIS-1.2"), remediation_template="disable it", enabled=True)
    upsert_rule(kv, r)
    r2 = Rule(rule_id="R-2", title="manual", category="x", platform="linux", severity="low",
              judge=Judge(operator="manual_review"), collect_query="", enabled=False)
    upsert_rule(kv, r2)

    enabled = load_enabled_rules(kv)
    assert len(enabled) == 1 and enabled[0].rule_id == "R-1", enabled
    got = enabled[0]
    assert got.judge.operator == "equals" and got.judge.on_missing == "fail"
    assert got.standard_refs == ("CIS-1.1", "CIS-1.2"), got.standard_refs
    assert got.coverage_query == "| tstats count by dest", got.coverage_query

    all_rules = list_all_rules(kv)
    assert [d["rule_id"] for d in all_rules] == ["R-1", "R-2"]   # 含 disabled，排序
    assert delete_rule(kv, "R-2") is True and delete_rule(kv, "nope") is False
    assert [d["rule_id"] for d in list_all_rules(kv)] == ["R-1"]

    # platform filter on load
    upsert_rule(kv, Rule(rule_id="W-1", title="win", category="x", platform="windows", severity="low",
                         judge=Judge(operator="expect_empty", field="x"), collect_query="q"))
    assert {x.rule_id for x in load_enabled_rules(kv, platform="linux")} == {"R-1"}

    # results write + query
    res = [
        Result(run_id="run1", rule_id="R-1", title="SSH", category="ssh", severity="high",
               host="h1", verdict="fail", actual="v=yes", expected="no", checked_at="2026-07-12T01:00:00Z"),
        Result(run_id="run1", rule_id="R-1", title="SSH", category="ssh", severity="high",
               host="h2", verdict="pass", actual="v=no", expected="no", checked_at="2026-07-12T02:00:00Z"),
    ]
    assert write_results(kv, "run1", res) == 2
    assert write_results(kv, "run1", []) == 0
    assert len(list_results(kv, run_id="run1")) == 2
    fails = list_results(kv, run_id="run1", verdict="fail")
    assert len(fails) == 1 and fails[0]["host"] == "h1"
    # checked_at 倒序：h2(02:00) 在前
    assert list_results(kv, host="h2")[0]["host"] == "h2"
    assert list_results(kv)[0]["checked_at"] == "2026-07-12T02:00:00Z"

    # runs
    write_run(kv, {"run_id": "run1", "score": 50.0, "finished_at": "2026-07-12T02:05:00Z"})
    write_run(kv, {"run_id": "run2", "score": 90.0, "finished_at": "2026-07-12T03:05:00Z"})
    assert [x["run_id"] for x in list_runs(kv)] == ["run2", "run1"]   # finished_at 倒序
    assert latest_run(kv)["run_id"] == "run2"

    # eol catalog
    assert eol_count(kv) == 0
    n = eol_bulk_upsert(kv, [
        {"product": "ubuntu", "cycle": "18.04", "eol": None, "eol_raw": "true"},
        {"product": "rhel", "cycle": "9", "eol": "2032-05-31", "eol_raw": "2032-05-31"},
    ])
    assert n == 2 and eol_count(kv) == 2
    hit = eol_lookup(kv, "rhel", "9")
    assert hit and hit["eol_raw"] == "2032-05-31"
    assert eol_lookup(kv, "ubuntu", "18.04")["eol_raw"] == "true"
    assert "eol" not in eol_lookup(kv, "ubuntu", "18.04")   # None 字段被剔除
    assert eol_lookup(kv, "ghost", "1") is None

    print("copilot_baseline_store self-check OK")


if __name__ == "__main__":
    demo()
