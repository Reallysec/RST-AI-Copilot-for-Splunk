# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""基线判定引擎编排（Elastic baseline/engine.py 港，async→sync）。

手动/定时触发 → 拉 enabled 规则 → 逐规则跑 collect SPL 取全主机当前配置态行（一规则
一次 dispatch）→ 逐主机 operators 纯函数判定（EOL 单开分支查本地 catalog）→ 写
copilot_baseline_results + copilot_baseline_runs（含合规评分）。

判定确定性（operators 纯函数 + 确定性 SPL 拼装）。kv/search 可注入 → run_baseline 用
fake 依赖离线自检。定时巡检由 copilot_tick 的 tick_baseline 驱动（默认关，ops 显式开），
每日一个日历边界、insert_if_absent 幂等认领（SHC 去重）。
"""
from __future__ import annotations

import logging
import time
from datetime import date, datetime, timezone
from typing import Any, Optional

import copilot_baseline_data as data
import copilot_baseline_eol as eol
import copilot_baseline_store as store
from copilot_baseline_core import (
    OP_EOL,
    OP_EXPECT_EMPTY,
    OP_EXPECT_NONEMPTY,
    Result,
    Rule,
    VERDICT_ERROR,
    VERDICT_FAIL,
    VERDICT_MANUAL,
    VERDICT_PASS,
    evaluate,
    summarize_actual,
    validate_rule_payload,
)

logger = logging.getLogger("rst.baseline.engine")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _score(pass_n: int, fail_n: int) -> float:
    """合规评分 = pass / (pass+fail) × 100。error/manual_review 不计入分母
    （无法判定的项不该拉低或抬高达标率）。无可判项时记 100。"""
    denom = pass_n + fail_n
    if denom == 0:
        return 100.0
    return round(pass_n / denom * 100, 1)


def _derive_date(iso: str) -> date:
    """从 ISO 时间串取日期（EOL 比对用）。解析失败退当日。"""
    try:
        return date.fromisoformat(iso[:10])
    except (TypeError, ValueError):
        return datetime.now(timezone.utc).date()


def _coverage_hosts(search, coverage_query: str, fm, cache: dict) -> set:
    """跑覆盖探针 SPL，返回上报了该数据源的 host 集合。按 query 串缓存（本轮多规则共享
    同一 datamodel 只搜一次）。取数失败 → 空集（视作全未覆盖 → 空行主机记 error，
    诚实兜底，绝不静默当合规 pass）。"""
    if coverage_query in cache:
        return cache[coverage_query]
    try:
        grouped = data.fetch_rule_rows(search, coverage_query, fm)
        hosts = set(grouped.keys())
    except Exception as e:  # noqa: BLE001
        logger.warning("baseline_coverage_fetch_failed", extra={"error": str(e)})
        hosts = set()
    cache[coverage_query] = hosts
    return hosts


def _judge_host(op: str, judge: dict, rows: list, host: str,
                cover_hosts: Optional[set], eval_day: date, lookup,
                rule_id: str = "") -> tuple[str, str]:
    """单主机判定：EOL 单开分支查本地 catalog，其余走纯函数 evaluate + 覆盖门。
    单主机判定异常 → error（不中断整轮 / 整个预览）。run_baseline 与 preview_rule 共用。"""
    try:
        if op == OP_EOL:
            return eol.judge_eol(rows, eval_day, lookup)
        verdict = evaluate(judge, rows)
        actual = summarize_actual(judge, rows)
        # 空行 且 主机未上报该数据源 → 无法区分「合规」与「没监控」→ error（不虚高合规分）。
        if cover_hosts is not None and not rows and host not in cover_hosts:
            return VERDICT_ERROR, "无监控数据（未覆盖）"
        return verdict, actual
    except Exception as e:  # noqa: BLE001 — 单主机判定异常 → error，不中断
        logger.warning("baseline_rule_eval_failed",
                       extra={"rule_id": rule_id, "host": host, "error": str(e)})
        return VERDICT_ERROR, f"error: {str(e)[:120]}"


def _build_result(run_id: str, rule: Rule, host: str, verdict: str,
                  actual: str, checked_at: str) -> Result:
    # remediation 仅 fail/manual_review 带（pass 无需整改）。
    remediation = rule.remediation_template if verdict in (VERDICT_FAIL, VERDICT_MANUAL) else ""
    return Result(
        run_id=run_id,
        rule_id=rule.rule_id,
        title=rule.title,
        category=rule.category,
        severity=rule.severity,
        host=host,
        verdict=verdict,
        actual=actual,
        expected=(rule.judge.expected or ""),
        checked_at=checked_at,
        standard_refs=rule.standard_refs,
        remediation=remediation,
    )


def _applies(rule: Rule, host_platform: Optional[str]) -> bool:
    """A rule for one platform is skipped on a host known to run the other one."""
    want = (rule.platform or "").lower()
    if want not in ("linux", "windows") or not host_platform:
        return True
    return want == host_platform


def run_baseline(session_key: str, run_id: str, hosts: Optional[list[str]] = None,
                 now_iso: Optional[str] = None, eval_date: Optional[date] = None,
                 *, kv=None, search=None) -> dict[str, Any]:
    """跑一轮基线判定。now_iso/eval_date/kv/search 可注入以保证可测/可复现。返回批次汇总。

    结构相较 ES 版做了 Splunk 优化：rule-outer + 一规则一次取数（fetch_rule_rows 拿回全
    主机行）+ host-inner 内存切片，把 hosts×rules 次 dispatch 压成 rules 次。判定语义不变
    （operators 是对行的纯函数）。
    """
    if kv is None:
        from copilot_kvstore import KVStore
        kv = KVStore(session_key)
    if search is None:
        search = data._default_search(session_key)
    fm = data.detect()

    started = now_iso or _now_iso()
    eval_day = eval_date or _derive_date(started)
    explicit_hosts = hosts is not None

    rules = store.load_enabled_rules(kv)
    if hosts is None:
        hosts = data.list_hosts(search, fm)
    platforms = data.host_platforms(search, fm)

    def _lookup(product: str, cycle: str):
        return store.eol_lookup(kv, product, cycle)

    counts = {VERDICT_PASS: 0, VERDICT_FAIL: 0, VERDICT_ERROR: 0, VERDICT_MANUAL: 0}
    results: list[Result] = []
    coverage_cache: dict[str, set] = {}

    for rule in rules:
        judge = rule.judge.as_dict()
        op = judge.get("operator")
        fetch_err: Optional[str] = None
        grouped: dict[str, list[dict[str, Any]]] = {}
        try:
            grouped = data.fetch_rule_rows(search, rule.collect_query, fm)
        except Exception as e:  # noqa: BLE001 — 该规则取数整体失败 → 每主机记 error，不中断整轮
            fetch_err = str(e)[:120]
            logger.warning("baseline_rule_fetch_failed",
                           extra={"rule_id": rule.rule_id, "error": str(e)})

        # 覆盖门：仅对带 coverage_query 的 empty/nonempty 规则启用。cover_hosts=None → 不启用（旧行为）。
        cover_hosts: Optional[set] = None
        if fetch_err is None and rule.coverage_query and op in (OP_EXPECT_EMPTY, OP_EXPECT_NONEMPTY):
            cover_hosts = _coverage_hosts(search, rule.coverage_query, fm, coverage_cache)

        for host in hosts:
            if not _applies(rule, platforms.get(host)):
                continue
            if fetch_err is not None:
                verdict, actual = VERDICT_ERROR, f"error: {fetch_err}"
            else:
                verdict, actual = _judge_host(op, judge, grouped.get(host, []), host,
                                              cover_hosts, eval_day, _lookup, rule.rule_id)
            counts[verdict] = counts.get(verdict, 0) + 1
            results.append(_build_result(run_id, rule, host, verdict, actual, started))

    store.write_results(kv, run_id, results)
    finished = now_iso or _now_iso()
    summary = {
        "run_id": run_id,
        "trigger": "manual" if explicit_hosts else "scheduled",
        "rule_count": len(rules),
        "host_count": len(hosts),
        "pass": counts[VERDICT_PASS],
        "fail": counts[VERDICT_FAIL],
        "error": counts[VERDICT_ERROR],
        "manual_review": counts[VERDICT_MANUAL],
        "score": _score(counts[VERDICT_PASS], counts[VERDICT_FAIL]),
        "started_at": started,
        "finished_at": finished,
    }
    store.write_run(kv, summary)
    logger.info("baseline_run_done", extra={k: summary[k] for k in
                ("run_id", "host_count", "rule_count", "pass", "fail", "score")})
    return summary


# ---- 试跑预览（#5 存前 dry-run，所见即所得）--------------------------------

def preview_rule(session_key: str, rule_payload: dict, hosts: Optional[list[str]] = None,
                 *, kv=None, search=None, now_iso: Optional[str] = None,
                 eval_date: Optional[date] = None, max_sample_rows: int = 50) -> dict[str, Any]:
    """跑一条**未入库**规则的 collect_query、逐主机判定，返回结果但**不写任何 KV**。

    存前所见即所得：作者写好规则先点「试跑」，看真实返回行 + 每主机 verdict，再决定导入。
    rule_payload 先过 validate_rule_payload（脏输入 raise ValueError 给 handler）。

    默认只判 collect 返回了行的主机（预览要快、要 WYSIWYG on 本规则数据，不额外枚举全网）；
    传 hosts 可显式指定（含无行主机，触发 expect_empty 合规判定 / 覆盖门）。
    // ponytail: 预览判 collect 命中的主机；全网合规态与覆盖门以真实巡检为准。
    掩码：预览是内部 RBAC 只读派搜（= 分析师搜索栏自跑），无 egress → sample_rows 明文，仅限量。
    """
    rule = validate_rule_payload(rule_payload)   # ValueError 上抛
    if search is None:
        search = data._default_search(session_key)
    fm = data.detect()
    started = now_iso or _now_iso()
    eval_day = eval_date or _derive_date(started)

    def _lookup(product: str, cycle: str):
        nonlocal kv
        if kv is None:
            from copilot_kvstore import KVStore
            kv = KVStore(session_key)
        return store.eol_lookup(kv, product, cycle)

    judge = rule.judge.as_dict()
    op = judge.get("operator")

    fetch_err: Optional[str] = None
    grouped: dict[str, list[dict[str, Any]]] = {}
    try:
        grouped = data.fetch_rule_rows(search, rule.collect_query, fm)
    except Exception as e:  # noqa: BLE001
        fetch_err = str(e)[:200]

    if hosts is None:
        hosts = sorted(grouped.keys())

    cover_hosts: Optional[set] = None
    if fetch_err is None and rule.coverage_query and op in (OP_EXPECT_EMPTY, OP_EXPECT_NONEMPTY):
        cover_hosts = _coverage_hosts(search, rule.coverage_query, fm, {})

    counts = {VERDICT_PASS: 0, VERDICT_FAIL: 0, VERDICT_ERROR: 0, VERDICT_MANUAL: 0}
    host_verdicts: list[dict[str, str]] = []
    platforms = data.host_platforms(search, fm)
    for host in hosts:
        if not _applies(rule, platforms.get(host)):
            continue
        if fetch_err is not None:
            verdict, actual = VERDICT_ERROR, f"error: {fetch_err}"
        else:
            verdict, actual = _judge_host(op, judge, grouped.get(host, []), host,
                                          cover_hosts, eval_day, _lookup, rule.rule_id)
        counts[verdict] = counts.get(verdict, 0) + 1
        host_verdicts.append({"host": host, "verdict": verdict, "actual": actual})

    all_rows = [r for rws in grouped.values() for r in rws]
    return {
        "rule_id": rule.rule_id,
        "title": rule.title,
        "operator": op,
        "collect_query": rule.collect_query,
        "row_count": len(all_rows),
        "host_count": len(hosts),
        "fetch_error": fetch_err,
        "counts": dict(counts),
        "hosts": host_verdicts,
        "sample_rows": all_rows[:max_sample_rows],
        "sample_truncated": len(all_rows) > max_sample_rows,
    }


# ---- 定时巡检（copilot_tick 驱动）------------------------------------------

def _baseline_stanza() -> dict:
    """copilot.conf [baseline] 合并读（无 session key，cli_common）。{} 即取默认。"""
    try:
        from splunk.clilib import cli_common
        return cli_common.getConfStanza("copilot", "baseline") or {}
    except Exception:
        return {}


def _schedule_enabled() -> bool:
    """定时基线巡检开关，默认关（每日多次搜索昂贵，ops 显式开）。"""
    from copilot_toolguard import conf_bool
    return conf_bool(_baseline_stanza().get("schedule_enabled"), default=False)


def _daily_boundary(now_epoch: float) -> str:
    return datetime.fromtimestamp(now_epoch, tz=timezone.utc).strftime("%Y-%m-%d")


def tick_baseline(kv, session_key):
    """TICK_JOB 入口：定时基线巡检。默认关；开启后每个 UTC 日历日跑一次。

    insert_if_absent 认领当日边界（跨 tick + SHC 幂等）；失败时释放认领，下次 tick 重试。
    返回本次触发的 run_id 列表（空 = 未开 / 已认领 / 出错）。
    """
    if not _schedule_enabled():
        return []
    now = time.time()
    boundary = _daily_boundary(now)
    run_id = f"sched-{boundary}"
    # 认领：已存在（pending 或已完成）→ 本日已有人接管，跳过。
    if not kv.insert_if_absent(store.RUNS_COLL, run_id,
                               {"_key": run_id, "run_id": run_id, "trigger": "scheduled",
                                "status": "pending", "started_at": _now_iso()}):
        return []
    try:
        run_baseline(session_key, run_id, kv=kv)   # hosts=None → 自动枚举
        return [run_id]
    except Exception as e:  # noqa: BLE001 — 释放认领，下 tick 重试，别留死 pending
        logger.warning("baseline_tick_failed", extra={"run_id": run_id, "error": str(e)})
        try:
            kv.delete(store.RUNS_COLL, run_id)
        except Exception:
            pass
        return []


# ---- 离线自检 --------------------------------------------------------------
def demo() -> None:
    from copilot_baseline_core import Judge
    from copilot_baseline_store import _FakeKV

    kv = _FakeKV()

    # 装规则：一条 equals（fail）、一条 expect_empty（pass）、一条 EOL、一条 manual
    store.upsert_rule(kv, Rule(rule_id="R-eq", title="SSH root", category="ssh", platform="linux",
                               severity="high", judge=Judge(operator="equals", field="v", expected="no",
                               on_missing="fail"), collect_query="COLLECT_EQ", remediation_template="fix ssh"))
    store.upsert_rule(kv, Rule(rule_id="R-empty", title="no listeners", category="net", platform="linux",
                               severity="medium", judge=Judge(operator="expect_empty", field="port"),
                               collect_query="COLLECT_EMPTY"))
    store.upsert_rule(kv, Rule(rule_id="R-eol", title="OS EOL", category="os", platform="linux",
                               severity="critical", judge=Judge(operator=OP_EOL, field="version"),
                               collect_query="COLLECT_OS"))
    store.upsert_rule(kv, Rule(rule_id="R-man", title="人工核查", category="misc", platform="linux",
                               severity="low", judge=Judge(operator="manual_review"), collect_query=""))
    # EOL catalog: ubuntu 18.04 已 EOL
    store.eol_bulk_upsert(kv, [{"product": "ubuntu", "cycle": "18.04", "eol": None, "eol_raw": "true"}])

    # fake search：按 collect_query 返回两主机的行
    def fake_search(spl: str, count: int = 0) -> list:
        if spl.strip() == "COLLECT_EQ":
            return [{"dest": "h1", "v": "yes"}, {"dest": "h2", "v": "no"}]   # h1 fail, h2 pass
        if spl.strip() == "COLLECT_EMPTY":
            return [{"dest": "h1", "port": "22"}]                            # h1 有行 fail; h2 无行 pass
        if spl.strip() == "COLLECT_OS":
            return [{"dest": "h1", "name": "Ubuntu", "version": "18.04.6"},  # EOL → fail
                    {"dest": "h2", "name": "Ubuntu", "version": "24.04"}]    # catalog 缺 24.04 → error
        return []

    summary = run_baseline("SK", "run1", hosts=["h1", "h2"],
                           now_iso="2026-07-12T00:00:00+00:00", kv=kv, search=fake_search)
    # 4 规则 × 2 主机 = 8 判定
    assert summary["rule_count"] == 4 and summary["host_count"] == 2
    total = summary["pass"] + summary["fail"] + summary["error"] + summary["manual_review"]
    assert total == 8, summary
    # 逐项预期：
    #  R-eq:    h1 fail, h2 pass
    #  R-empty: h1 fail, h2 pass
    #  R-eol:   h1 fail(EOL true), h2 error(catalog 缺 cycle)
    #  R-man:   h1 manual, h2 manual
    assert summary["pass"] == 2, summary
    assert summary["fail"] == 3, summary
    assert summary["error"] == 1, summary
    assert summary["manual_review"] == 2, summary
    # score = pass/(pass+fail)*100 = 2/5*100 = 40.0（error/manual 不入分母）
    assert summary["score"] == 40.0, summary["score"]
    assert summary["trigger"] == "manual"

    # 结果落库 + remediation 只 fail/manual 带
    rows = store.list_results(kv, run_id="run1")
    assert len(rows) == 8
    eq_h1 = [r for r in rows if r["rule_id"] == "R-eq" and r["host"] == "h1"][0]
    assert eq_h1["verdict"] == "fail" and eq_h1["remediation"] == "fix ssh"
    eq_h2 = [r for r in rows if r["rule_id"] == "R-eq" and r["host"] == "h2"][0]
    assert eq_h2["verdict"] == "pass" and eq_h2["remediation"] == ""
    assert store.latest_run(kv)["run_id"] == "run1"

    # 无可判项 → score 100
    empty_kv = _FakeKV()
    s2 = run_baseline("SK", "run2", hosts=[], now_iso="2026-07-12T00:00:00+00:00",
                      kv=empty_kv, search=fake_search)
    assert s2["score"] == 100.0 and s2["host_count"] == 0

    # 规则取数整体失败 → 该规则每主机 error（不中断）
    boom_kv = _FakeKV()
    store.upsert_rule(boom_kv, Rule(rule_id="R-x", title="x", category="c", platform="linux",
                                    severity="low", judge=Judge(operator="expect_nonempty", field="f"),
                                    collect_query="Q"))

    def boom_search(spl, count=0):
        raise RuntimeError("splunk down")
    s3 = run_baseline("SK", "run3", hosts=["h1"], now_iso="2026-07-12T00:00:00+00:00",
                      kv=boom_kv, search=boom_search)
    assert s3["error"] == 1 and s3["fail"] == 0, s3

    # ---- 覆盖门（P1-4）：expect_empty 对未上报数据源的主机不再虚高 pass ----
    cov_kv = _FakeKV()
    store.upsert_rule(cov_kv, Rule(rule_id="R-cov", title="telnet 未监听", category="net", platform="linux",
                                   severity="high", judge=Judge(operator="expect_empty", field="port"),
                                   collect_query="COLLECT_COV", coverage_query="COVERAGE_PORTS"))

    def cov_search(spl, count=0):
        s = spl.strip()
        if s == "COLLECT_COV":
            return [{"dest": "h1", "port": "23"}]          # h1 有违规行 → fail
        if s == "COVERAGE_PORTS":
            return [{"dest": "h1"}, {"dest": "h2"}]         # h1/h2 有 Ports 数据；h3 无
        return []
    scov = run_baseline("SK", "runc", hosts=["h1", "h2", "h3"],
                        now_iso="2026-07-12T00:00:00+00:00", kv=cov_kv, search=cov_search)
    #  h1 有违规行 → fail；h2 空+已覆盖 → pass（真合规）；h3 空+未覆盖 → error（没监控，不虚高）
    assert scov["fail"] == 1 and scov["pass"] == 1 and scov["error"] == 1, scov
    assert scov["score"] == 50.0, scov["score"]            # error 不入分母：pass/(pass+fail)=1/2
    crows = store.list_results(cov_kv, run_id="runc")
    h3 = [r for r in crows if r["host"] == "h3"][0]
    assert h3["verdict"] == "error" and "无监控" in h3["actual"], h3
    h2 = [r for r in crows if r["host"] == "h2"][0]
    assert h2["verdict"] == "pass", h2                     # 已覆盖 → 正常判 pass

    # ---- 试跑预览（#5 dry-run，不落 KV）----
    prev_kv = _FakeKV()

    def prev_search(spl, count=0):
        if spl.strip() == "COLLECT_TELNET":
            return [{"dest": "h1", "port": "23"}]      # h1 有违规行 → fail
        return []
    pv = preview_rule("SK", {"rule_id": "P-1", "title": "telnet 未监听", "severity": "high",
                             "judge": {"operator": "expect_empty", "field": "port"},
                             "collect": {"query": "COLLECT_TELNET"}}, kv=prev_kv, search=prev_search)
    assert pv["rule_id"] == "P-1" and pv["row_count"] == 1 and pv["host_count"] == 1
    assert pv["counts"]["fail"] == 1 and pv["counts"]["pass"] == 0, pv
    assert pv["hosts"][0]["host"] == "h1" and pv["hosts"][0]["verdict"] == "fail"
    assert len(pv["sample_rows"]) == 1 and pv["sample_truncated"] is False
    # 不落 KV：results 空 + 无 run 汇总
    assert store.list_results(prev_kv, run_id="P-1") == []
    assert store.latest_run(prev_kv) is None

    # 显式主机 → expect_empty 合规主机可见（无行 → pass）
    pv_explicit = preview_rule("SK", {"rule_id": "P-1", "title": "t", "severity": "high",
                                      "judge": {"operator": "expect_empty", "field": "port"},
                                      "collect": {"query": "COLLECT_TELNET"}},
                               hosts=["h1", "h2"], kv=prev_kv, search=prev_search)
    assert pv_explicit["counts"]["fail"] == 1 and pv_explicit["counts"]["pass"] == 1, pv_explicit

    # EOL 分支（查注入的 catalog KV）
    eol_kv = _FakeKV()
    store.eol_bulk_upsert(eol_kv, [{"product": "ubuntu", "cycle": "18.04", "eol": None, "eol_raw": "true"}])
    pv_eol = preview_rule("SK", {"rule_id": "P-eol", "title": "OS EOL", "severity": "critical",
                                 "judge": {"operator": "eol", "field": "version"},
                                 "collect": {"query": "OS"}}, kv=eol_kv,
                          search=lambda spl, count=0: [{"dest": "h1", "name": "Ubuntu", "version": "18.04.6"}])
    assert pv_eol["counts"]["fail"] == 1, pv_eol       # ubuntu 18.04 已 EOL

    # 取数失败 → 该主机 error（不崩）
    pv_boom = preview_rule("SK", {"rule_id": "P-b", "title": "b", "severity": "low",
                                  "judge": {"operator": "expect_nonempty", "field": "f"},
                                  "collect": {"query": "Q"}}, hosts=["h1"], kv=prev_kv,
                           search=lambda spl, count=0: (_ for _ in ()).throw(RuntimeError("down")))
    assert pv_boom["counts"]["error"] == 1 and pv_boom["fetch_error"], pv_boom

    # 脏 payload → ValueError 上抛
    try:
        preview_rule("SK", {"rule_id": "x"}, kv=prev_kv, search=prev_search)
        raise AssertionError("应抛 ValueError")
    except ValueError:
        pass

    # tick 默认关 → []
    assert tick_baseline(_FakeKV(), "SK") == []
    # 强开 → 认领 + 跑一轮；再调同日跳过
    tick_kv = _FakeKV()
    store.upsert_rule(tick_kv, Rule(rule_id="R-m", title="m", category="c", platform="linux",
                                    severity="low", judge=Judge(operator="manual_review"), collect_query=""))
    global _schedule_enabled
    real = _schedule_enabled
    _schedule_enabled = lambda: True
    try:
        fired = tick_baseline(tick_kv, "SK")
        assert len(fired) == 1 and fired[0].startswith("sched-"), fired
        assert tick_baseline(tick_kv, "SK") == []       # 当日已认领，跳过
    finally:
        _schedule_enabled = real

    print("copilot_baseline_engine self-check OK")


if __name__ == "__main__":
    demo()
