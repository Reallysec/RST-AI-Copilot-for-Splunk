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
