# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""copilot_platform: each check's degrade path with mocked splunkd responses."""

import copilot_platform as cp


def _entry(content):
    return {"entry": [{"content": content}]}


def _rest(mapping):
    def rest(path):
        for k, v in mapping.items():
            if path.endswith(k):
                if isinstance(v, Exception):
                    raise v
                return v
        raise RuntimeError("HTTP 404 Not Found")
    return rest


def test_every_probe_failing_degrades_to_unknown():
    def boom(*_a):
        raise RuntimeError("HTTP 403 Forbidden")
    r = cp.run_all(boom, boom)
    assert r["verdict"] == "unknown"
    assert {c["verdict"] for c in r["checks"]} == {"unknown"}
    assert all("权限不足" in c["summary"] for c in r["checks"])


def test_free_licence_box_404s_are_not_failures():
    rest = _rest({"cluster/manager/info": RuntimeError("HTTP 404 Not Found"),
                  "licenser/pools": RuntimeError("HTTP 404 Not Found")})
    assert cp.check_indexer_cluster(rest)["verdict"] == "ok"
    lic = cp.check_license_usage(rest, cp.DEFAULTS)
    assert lic["verdict"] == "unknown" and "端点不存在" in lic["summary"]


def test_licence_violation_is_fail():
    rest = _rest({"licenser/pools": _entry({"stack_id": "e", "used_bytes": 1, "quota": 100}),
                  "licenser/localpeer": _entry({"warning_count": "5"})})
    assert cp.check_license_usage(rest, cp.DEFAULTS)["verdict"] == "fail"


def test_kvstore_states():
    for status, verdict in (("ready", "ok"), ("starting", "warn"), ("disabled", "fail"), ("failed", "fail")):
        rest = _rest({"kvstore/status": _entry({"current": {"status": status}})})
        assert cp.check_kvstore(rest)["verdict"] == verdict, status


def test_scheduler_thresholds_from_conf():
    def search(spl):
        if "savedsearch_name" in spl:
            return []
        return [{"total": "100", "skipped": "10"}]
    assert cp.check_scheduler_skipped(search, cp.DEFAULTS)["verdict"] == "warn"
    assert cp.check_scheduler_skipped(search, cp.thresholds({"skipped_fail_pct": "10"}))["verdict"] == "fail"


def test_freshness_skips_tiny_sourcetypes_and_search_failure_is_unknown():
    fresh, tb = cp.check_freshness_and_time(lambda _s: [{"sourcetype": "rare", "totalCount": "2",
                                                        "recentTime": "0", "age_s": "999999", "ahead_s": "0"}],
                                            cp.DEFAULTS)
    assert fresh["verdict"] == "unknown" and tb["verdict"] == "ok"

    def boom(_s):
        raise RuntimeError("search timed out")
    fresh, tb = cp.check_freshness_and_time(boom, cp.DEFAULTS)
    assert fresh["verdict"] == tb["verdict"] == "unknown"
    assert "超时" in fresh["summary"]


def test_interpret_fallback_orders_fail_first():
    problems = [{"id": "a", "title": "A", "verdict": "warn", "summary": "s", "advice": ""},
                {"id": "b", "title": "B", "verdict": "fail", "summary": "s", "advice": "do"}]
    fb = cp.fallback_interpretation(problems)
    assert [a["title"] for a in fb["actions"]] == ["B", "A"]
    assert fb["actions"][1]["how"]  # advice missing → generic line, never empty


def _rows(*rows):
    return lambda _spl: list(rows)


def test_forwarders_silent_share_decides_and_names_stay_out_of_the_summary():
    def fwd(silent, total):
        return {"host": "web-1", "silent_min": "120", "is_silent": "1" if silent else "0",
                "silent": str(silent), "total": str(total)}
    assert cp.check_forwarders(_rows(), cp.DEFAULTS)["verdict"] == "ok"  # no forwarders is not a fault
    assert cp.check_forwarders(_rows(fwd(0, 4)), cp.DEFAULTS)["verdict"] == "ok"
    warn = cp.check_forwarders(_rows(fwd(1, 4)), cp.DEFAULTS)
    assert warn["verdict"] == "warn" and cp.check_forwarders(_rows(fwd(2, 4)), cp.DEFAULTS)["verdict"] == "fail"
    # The summary reaches the LLM as free text, where a host name cannot be masked.
    assert "web-1" not in warn["summary"] and warn["detail"]["silent_forwarders"][0]["host"] == "web-1"


def test_index_queues_point_at_the_last_blocked_one():
    def q(name, pct):
        return {"host": "i", "name": name, "samples": "120", "blocked_pct": str(pct)}
    r = cp.check_index_queues(_rows(q("parsingqueue", 60), q("typingqueue", 40), q("indexqueue", 0)), cp.DEFAULTS)
    assert r["verdict"] == "fail" and r["advice"].startswith("阻塞从 typingqueue 开始")
    r = cp.check_index_queues(_rows(q("parsingqueue", 12), q("indexqueue", 11)), cp.DEFAULTS)
    assert r["verdict"] == "warn" and "写盘" in r["advice"]
    assert cp.check_index_queues(_rows(q("aggqueue", 3)), cp.DEFAULTS)["verdict"] == "ok"
    assert cp.check_index_queues(_rows(), cp.DEFAULTS)["verdict"] == "unknown"


def test_disk_space_fails_below_splunks_own_floor():
    def part(avail_mb, cap_mb=1e6):
        return {"splunk_server": "i", "mount_point": "/", "capacity": str(cap_mb), "available": str(avail_mb),
                "free_pct": str(avail_mb / cap_mb * 100)}
    for mb, cap, want in ((5e5, 1e6, "ok"), (1e5, 1e6, "warn"), (4e4, 1e6, "fail"), (4e3, 1e4, "fail")):
        assert cp.check_disk_space(_rows(part(mb, cap)), cp.DEFAULTS)["verdict"] == want, mb


def test_search_concurrency_against_this_hosts_limit():
    rest = _rest({"search-concurrency": _entry({"max_hist_searches": 10}), "server/info": _entry({"host": "sh-1"})})
    seen = []

    def search(p95, peak):
        def run(spl):
            seen.append(spl)
            return [{"samples": "100", "peak": str(peak), "p95": str(p95), "at_limit": "5"}]
        return run
    # A short peak is normal; what counts is being near the limit most of the time.
    assert cp.check_search_concurrency(rest, search(3, 10), cp.DEFAULTS)["verdict"] == "ok"
    assert cp.check_search_concurrency(rest, search(8, 10), cp.DEFAULTS)["verdict"] == "warn"
    assert cp.check_search_concurrency(rest, search(10, 10), cp.DEFAULTS)["verdict"] == "fail"
    assert 'host="sh-1"' in seen[0]
    odd = _rest({"search-concurrency": _entry({"max_hist_searches": 10}), "server/info": _entry({"host": 'a" OR "b'})})
    assert cp.check_search_concurrency(odd, search(3, 3), cp.DEFAULTS)["verdict"] == "unknown"


def test_datamodel_acceleration():
    def rest(*models):
        return lambda _p: {"entry": [{"name": "tstats:DM_CIM_" + n, "content": {
            "summary.id": "DM_CIM_" + n, "summary.complete": c, "summary.last_error": e}} for n, c, e in models]}
    assert cp.check_datamodel_accel(rest(), cp.DEFAULTS)["verdict"] == "ok"
    assert cp.check_datamodel_accel(rest(("Web", 1, "")), cp.DEFAULTS)["verdict"] == "ok"
    r = cp.check_datamodel_accel(rest(("Web", 1, ""), ("Endpoint", 0.3, "")), cp.DEFAULTS)
    assert r["verdict"] == "warn" and r["detail"]["models"][0] == {
        "model": "CIM_Endpoint", "complete_pct": 30.0, "size_mb": 0.0, "last_error": ""}
    assert cp.check_datamodel_accel(rest(("Web", 1, "disk full")), cp.DEFAULTS)["verdict"] == "warn"


def test_disk_space_headline_is_the_partition_that_fails():
    big = {"splunk_server": "a", "mount_point": "/", "capacity": "1000000", "available": "120000", "free_pct": "12"}
    small = {"splunk_server": "b", "mount_point": "/opt", "capacity": "10000", "available": "4096", "free_pct": "41"}
    r = cp.check_disk_space(_rows(big, small), cp.DEFAULTS)
    assert r["verdict"] == "fail" and "41%" in r["summary"] and r["detail"]["partitions"][0]["mount"] == "/opt"
    boot = {"splunk_server": "a", "mount_point": "/boot", "capacity": "1000", "available": "700", "free_pct": "70"}
    assert cp.check_disk_space(_rows(boot), cp.DEFAULTS)["verdict"] == "ok"  # too small to ever meet the floor


def test_english_report_has_no_chinese_left(monkeypatch):
    # Every branch the demo reaches, its failures, and the English fallback reading.
    import inspect
    import re
    import textwrap
    reports, real = [], cp.run_all
    monkeypatch.setattr(cp, "run_all", lambda *a, **k: (reports.append(real(*a, **{**k, "lang": "en"})), real(*a, **k))[1])
    cp.demo()
    assert len(reports) == 2 and "en" not in reports[0]["checks"][0]
    for rep in reports:
        text = repr(rep["checks"]) + repr(cp.fallback_interpretation(cp.problem_checks(rep), "en"))
        assert not re.search(r"[一-鿿，。：（）]", text), text
    # Branches the demo does not reach: no English pair may contain Chinese.
    import ast
    for node in ast.walk(ast.parse(textwrap.dedent(inspect.getsource(cp)))):
        for kw in getattr(node, "keywords", []):
            if kw.arg == "en":
                bad = [n.value for n in ast.walk(kw.value) if isinstance(n, ast.Constant)
                       and isinstance(n.value, str) and re.search(r"[一-鿿]", n.value)]
                assert not bad, bad


def test_runbook_lookup_uses_both_languages():
    q = cp.retrieval_query([{"id": "disk_space", "title": "Disk space", "summary": "Partitions low on space: 1."}])
    assert "磁盘空间" in q and "Disk space" in q and "Partitions low" in q
