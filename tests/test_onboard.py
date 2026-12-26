# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""数据接入助手：启发式判定 / spec 渲染 / 试跑 SPL / conf 写入与回滚 / handler 闸门。"""

import json
import os

import pytest

import copilot_onboard as ob


# ── analyze ──────────────────────────────────────────────────────────────
def test_analyze_pan_traffic_like_csv_is_csv_with_header():
    sample = "receive_time,src,dst,action\n2026/09/18 10:00:00,10.0.0.5,10.1.1.1,allow\n2026/09/18 10:00:01,10.0.0.6,10.1.1.2,deny"
    a = ob.analyze(sample)
    assert a["format"] == "csv" and a["delimiter"] == "," and a["fields"][:2] == ["receive_time", "src"]
    assert a["timestamp"]["time_format"] == "%Y/%m/%d %H:%M:%S"


def test_analyze_sshd_syslog():
    lines = [f"Sep 18 10:00:{i:02d} web01 sshd[4{i}]: Failed password for invalid user admin from 10.0.0.5 port 5{i} ssh2"
             for i in range(6)]
    a = ob.analyze("\n".join(lines))
    assert a["format"] == "syslog" and a["program"] == "sshd" and a["host"] == "web01"
    assert a["timestamp"]["time_format"] == "%b %d %H:%M:%S" and a["timestamp"]["prefix"] == ""


def test_analyze_multiline_stacktrace():
    sample = ("2026-09-18 10:00:00 ERROR boom\n  at a.b.c(Foo.java:1)\n  at d.e.f(Bar.java:2)\n"
              "2026-09-18 10:00:05 ERROR again\n  at x.y.z(Baz.java:3)\n  at q.w.e(Q.java:4)\n  at r.t.y(R.java:5)")
    assert ob.analyze(sample)["format"] == "multiline"


def test_analyze_truncates_and_ignores_blank_lines():
    sample = "\n".join(["a=1 b=2"] * 500 + ["", "  "])
    a = ob.analyze(sample)
    assert a["line_count"] == ob.MAX_SAMPLE_LINES and a["format"] == "kv"


# ── spec → conf → spl ────────────────────────────────────────────────────
SPEC_RAW = {
    "format": "syslog",
    "props": {"TIME_FORMAT": "%b %d %H:%M:%S", "SHOULD_LINEMERGE": "false", "MAX_TIMESTAMP_LOOKAHEAD": 20},
    "extractions": [
        {"name": "sshd_fail", "regex": r"Failed password for (?:invalid user )?(?<user>\S+) from (?<src>\S+) port (?<src_port>\d+)"},
        {"name": "python_style", "regex": r"(?P<pyname>\d+)"},
        {"name": "no_group", "regex": r"\d+"},
    ],
    "evals": [{"field": "action", "expr": "\"failure\""}, {"field": "bad field", "expr": "1"}],
    "cim": {"model": "Authentication", "mapping": {"user": "user", "src": "src", "dest": "host", "app": "program"}},
    "confidence": "high",
}


def test_normalize_keeps_only_valid_pieces():
    spec = ob.normalize_spec(SPEC_RAW, "linux_secure")
    names = [e["name"] for e in spec["extractions"]]
    assert names == ["sshd_fail", "python_style"]  # no_group 没有命名组，丢
    assert spec["extractions"][0]["fields"] == ["user", "src", "src_port"]
    assert [v["field"] for v in spec["evals"]] == ["action"]
    assert spec["props"]["MAX_TIMESTAMP_LOOKAHEAD"] == "20"
    assert spec["cim"]["model"] == "Authentication"


def test_render_props_has_stanza_extract_eval_alias():
    spec = ob.normalize_spec(SPEC_RAW, "linux_secure")
    txt = ob.render_props(spec)
    assert txt.startswith("[linux_secure]\n")
    assert "EXTRACT-sshd_fail = Failed password" in txt
    assert "EVAL-action = \"failure\"" in txt
    assert "FIELDALIAS-cim = program AS app host AS dest" in txt
    assert "TIME_FORMAT = %b %d %H:%M:%S" in txt


def test_dryrun_spl_is_read_only_and_counts_every_field():
    spec = ob.normalize_spec(SPEC_RAW, "linux_secure")
    spl, fields = ob.dryrun_spl("rst_demo", "linux_secure", spec, 500)
    assert spl.startswith('search index="rst_demo" sourcetype="linux_secure" | head 500 | rex field=_raw "')
    assert '\\"' not in spl.split("| rex")[1].split('"')[1][:5]  # 正则里的引号已转义
    assert 'count(user) as "user", first(user) as "_s_user"' in spl and 'count(dest) as "dest"' in spl
    assert "eval dest=coalesce(dest, 'host')" in spl
    assert all(cmd not in spl for cmd in ("delete", "outputlookup", "collect"))
    assert set(fields) >= {"user", "src", "src_port", "pyname", "action", "dest", "app"}


def test_coverage_and_cim_check():
    spec = ob.normalize_spec(SPEC_RAW, "linux_secure")
    _spl, fields = ob.dryrun_spl("i", "s", spec)
    rows = [{"_total": "200", "user": "190", "src": "200", "src_port": "200", "pyname": "0",
             "action": "200", "dest": "200", "app": "200"}]
    cov = ob.coverage_from_rows(rows, fields)
    assert cov["total"] == 200 and cov["field_count"] == 7 and cov["covered"] == 6
    cim = ob.cim_check(spec, cov)
    assert cim["missing"] == [] and {m["field"] for m in cim["mapped"]} == set(ob.CIM_MIN_FIELDS["Authentication"])
    cim2 = ob.cim_check(spec, cov, required=["user", "signature"])
    assert cim2["missing"] == ["signature"]


def test_native_kv_fields_in_cim_mapping_are_counted():
    """pan:traffic 走查：kv 日志 KV_MODE=auto 自带 action/bytes，mapping 里 src==cim 也要数，否则 CIM 误报缺失。"""
    spec = ob.normalize_spec({"props": {"KV_MODE": "auto"},
                              "cim": {"model": "Network_Traffic",
                                      "mapping": {"src": "src_ip", "action": "action", "bytes": "bytes"}}}, "pan")
    spl, fields = ob.dryrun_spl("i", "pan", spec)
    assert set(fields) == {"src", "action", "bytes"} and "eval src=coalesce(src, 'src_ip')" in spl
    assert "coalesce(action" not in spl
    cov = ob.coverage_from_rows([{"_total": "10", "src": "10", "action": "10", "bytes": "9"}], fields)
    assert ob.cim_check(spec, cov)["missing"] == ["dest", "dest_port", "src_port", "transport"]


def test_iso_timestamp_without_zone_detected():
    a = ob.analyze(chr(10).join(f"2026-09-18T10:00:0{i} action=allow src_ip=10.0.0.{i}" for i in range(5)))
    assert a["timestamp"] and a["timestamp"]["time_format"] == "%Y-%m-%dT%H:%M:%S" and a["timestamp"]["prefix"] == ""


def test_coverage_with_no_rows_is_zero_not_crash():
    cov = ob.coverage_from_rows([], ["a"])
    assert cov["total"] == 0 and cov["fields"][0]["ratio"] == 0.0 and cov["overall"] == 0.0


# ── apply / rollback ─────────────────────────────────────────────────────
def test_apply_merges_and_rollback_restores(tmp_path):
    app = tmp_path / "search"
    (app / "local").mkdir(parents=True)
    (app / "local" / "props.conf").write_text("[keep]\nTZ = UTC\n\n[linux_secure]\nOLD = 1\n", encoding="utf8")
    r = ob.apply_conf(str(app), "props", "[linux_secure]\nEXTRACT-x = (?<x>\\d+)\n")
    text = (app / "local" / "props.conf").read_text(encoding="utf8")
    assert "[keep]" in text and "TZ = UTC" in text
    assert "EXTRACT-x = (?<x>\\d+)" in text and "OLD = 1" not in text  # 同名 stanza 整段替换
    assert os.path.exists(r["backup"])
    rb = ob.rollback_conf(str(app), "props")
    assert rb["restored_from"] == r["backup"]
    assert "OLD = 1" in (app / "local" / "props.conf").read_text(encoding="utf8")
    assert not os.path.exists(r["backup"])


def test_apply_refuses_other_conf_names(tmp_path):
    with pytest.raises(ValueError):
        ob.apply_conf(str(tmp_path), "authorize", "[x]\ny = 1\n")


@pytest.mark.parametrize("name, text", [
    ("props", "[source::...x]\ninvalid_cause = archive\nunarchive_cmd = id"),
    ("props", "[x]\nTRANSFORMS-drop = nullq"),
    ("props", "[x]\nEXTRACT-a = (?<a>x)\n  unarchive_cmd = id"),  # continuation = a second key once written
    ("props", "[x]\nEXTRACT-a = (?<a>x)\runarchive_cmd = id"),
    ("props", "[DEFAULT]\nunarchive_cmd = id\n[x]\nTZ = UTC"),
    ("props", "[x]\nunarchive_cmd"),
    ("transforms", "[x]\nREGEX = .\nDEST_KEY = queue\nFORMAT = nullQueue"),
])
def test_apply_refuses_keys_the_generator_never_writes(tmp_path, name, text):
    """Audit 2026-12: apply writes another app's files directly, so only the generator's keys."""
    from copilot_coded import CodedValueError
    with pytest.raises(CodedValueError) as ei:
        ob.apply_conf(str(tmp_path), name, text)
    assert ei.value.code == "onboard_key_not_allowed"
    assert not (tmp_path / "local").exists()


def test_everything_the_generator_renders_can_be_applied(tmp_path):
    raw = {**SPEC_RAW, "props": {**SPEC_RAW["props"], "INDEXED_EXTRACTIONS": "csv", "FIELD_DELIMITER": ",",
                                 "unarchive_cmd": "id", "RENAME_ME": "x"}}
    spec = ob.normalize_spec(raw, "linux_secure")
    assert "INDEXED_EXTRACTIONS" in spec["props"] and "RENAME_ME" not in spec["props"]
    ob.apply_conf(str(tmp_path), "props", ob.render_props(spec))
    ob.check_conf("transforms", '[x_fields]\nDELIMS = ","\nFIELDS = a, b\n')


def test_safe_app_name():
    assert ob.safe_app_name("search") and ob.safe_app_name("Splunk_TA_nix")
    assert not ob.safe_app_name("../etc") and not ob.safe_app_name("") and not ob.safe_app_name("a/b")


# ── handler gating ───────────────────────────────────────────────────────
def test_handler_gates_ops_by_capability(monkeypatch):
    import splunk.entity as entity
    import copilot_onboard_handler as h
    from copilot_api_errors import ApiError

    def caps(c):
        monkeypatch.setattr(entity, "getEntities", lambda *a, **k: {"context": {"capabilities": sorted(c)}})

    handler = h.CopilotOnboardHandler()
    handler.getSessionKey = lambda: "sk"
    calls = []
    for name in ("_analyze", "_generate", "_dryrun", "_apply", "_rollback"):
        monkeypatch.setattr(handler, name, lambda ci, sk, u, _n=name: calls.append(_n))

    class Args:
        data = {}

    for op, cap_set, ok in [("analyze", {"copilot_use"}, False), ("analyze", {"copilot_write"}, True),
                            ("apply", {"copilot_write"}, False), ("apply", {"copilot_admin"}, False),
                            ("apply", {"copilot_admin", "admin_all_objects"}, True),
                            ("rollback", {"copilot_admin"}, False),
                            ("rollback", {"copilot_admin", "admin_all_objects"}, True)]:
        caps(cap_set)
        handler._cap_cache = None
        if hasattr(handler, "_caps_cache"):
            handler._caps_cache = None
        Args.data = {"op": [op]}
        handler.callerArgs = Args
        if ok:
            handler.handleCreate({"result": type("R", (), {"append": lambda *_a: None})()})
            assert calls[-1] == f"_{op}"
        else:
            with pytest.raises(ApiError) as ei:
                handler.handleCreate({"result": type("R", (), {"append": lambda *_a: None})()})
            assert json.loads(str(ei.value))["code"] == "forbidden"


def test_every_error_code_used_here_is_registered():
    from copilot_api_errors import MESSAGES
    assert {"onboard_no_sample", "onboard_app_missing", "feature_sealed", "llm_error", "search_failed"} <= set(MESSAGES)


def test_rollback_never_deletes_a_file_we_did_not_write(tmp_path):
    # Customer already has transforms.conf; we only ever applied props.
    app = tmp_path / "search"
    (app / "local").mkdir(parents=True)
    theirs = app / "local" / "transforms.conf"
    theirs.write_text("[asset_owner]\nfilename = asset_owner.csv\n", encoding="utf8")
    ob.apply_conf(str(app), "props", "[x]\nEXTRACT-a = (?<a>\\d+)\n")
    rb = ob.rollback_conf(str(app), "transforms")
    assert rb["removed"] is False and theirs.exists()
    # props was created by us → rollback removes it and its marker
    rb = ob.rollback_conf(str(app), "props")
    assert rb["removed"] is True
    assert not (app / "local" / "props.conf").exists()
    assert not (app / "local" / ("props.conf" + ob._CREATED_MARK)).exists()


def test_dryrun_tests_the_edited_props_not_the_generated_spec():
    """Audit M: dry-run rendered its search from the LLM spec while Apply wrote
    the edited props text."""
    spec = ob.normalize_spec(SPEC_RAW, "linux_secure")
    edited = ob.render_props(spec).replace("EXTRACT-sshd_fail", "EXTRACT-renamed").replace(
        'EVAL-action = "failure"', 'EVAL-outcome = "bad"')
    edited += r"EXTRACT-extra = id=(?<req_id>\d+) in message" + "\n"
    got = ob.spec_from_props(edited, spec)
    assert [e["name"] for e in got["extractions"]] == ["renamed", "python_style", "extra"]
    assert got["extractions"][-1]["source_field"] == "message"
    assert got["extractions"][-1]["fields"] == ["req_id"]
    assert [v["field"] for v in got["evals"]] == ["outcome"]
    assert got["cim"]["model"] == spec["cim"]["model"]
    assert got["cim"]["mapping"]["dest"] == "host"
    spl, fields = ob.dryrun_spl("main", "linux_secure", got)
    assert "req_id" in fields and "outcome" in fields and "action" not in fields


def test_spec_from_unparseable_props_keeps_spec():
    spec = ob.normalize_spec(SPEC_RAW, "linux_secure")
    assert ob.spec_from_props("no stanza here", spec) == spec


def test_rollback_undoes_only_what_the_last_apply_wrote(tmp_path):
    """Audit M: apply A (props+transforms), apply B (props only), rollback used
    to restore transforms from A's backup too."""
    app = tmp_path / "search"
    (app / "local").mkdir(parents=True)
    ob.record_apply(str(app), ["props", "transforms"])
    ob.record_apply(str(app), ["props"])
    assert ob.pop_apply(str(app)) == ["props"]
    assert ob.pop_apply(str(app)) == ["props", "transforms"]
    assert ob.pop_apply(str(app)) is None
