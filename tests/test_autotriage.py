# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Alert-action results parsing (gzipped CSV -> alert dicts)."""

import csv
import gzip
import io

import copilot_autotriage as at
from copilot_triage import coerce_rank


def _make_gzip_csv(tmp_path, rows, fieldnames):
    p = tmp_path / "results.csv.gz"
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fieldnames)
    w.writeheader()
    for r in rows:
        w.writerow(r)
    with gzip.open(p, "wt", encoding="utf-8", newline="") as fh:
        fh.write(buf.getvalue())
    return str(p)


def test_reads_rows(tmp_path):
    path = _make_gzip_csv(
        tmp_path,
        [{"signature": "login_failed", "src_ip": "203.0.113.5", "user": "admin"},
         {"signature": "port_scan", "src_ip": "198.51.100.7", "user": ""}],
        ["signature", "src_ip", "user"],
    )
    rows = at._read_results(path)
    assert len(rows) == 2
    # empty values dropped
    assert "user" not in rows[1]
    assert rows[0]["signature"] == "login_failed"


def test_drops_mv_columns(tmp_path):
    path = _make_gzip_csv(
        tmp_path,
        [{"signature": "x", "__mv_signature": "$x$"}],
        ["signature", "__mv_signature"],
    )
    rows = at._read_results(path)
    assert rows and "__mv_signature" not in rows[0]


def test_missing_file_returns_empty():
    assert at._read_results("/nope/does-not-exist.csv.gz") == []
    assert at._read_results("") == []


def test_coerce_rank():
    # LLM may return str/float/None/garbage; all must sort as ints
    assert coerce_rank(2) == 2
    assert coerce_rank("3") == 3
    assert coerce_rank("1.0") == 1
    assert coerce_rank(None) == 999
    assert coerce_rank("high") == 999
    assert coerce_rank(True) == 999  # bool is not a rank
    assert coerce_rank(0) == 0       # 0 is a valid (top) rank, not falsy-dropped


def test_coerce_rank_sorts_mixed():
    # the actual failure: str rank and int default in one sort -> TypeError pre-fix
    rows = [{"priority_rank": coerce_rank("5")}, {"priority_rank": coerce_rank(None)},
            {"priority_rank": coerce_rank(1)}]
    rows.sort(key=lambda x: x["priority_rank"])
    assert [r["priority_rank"] for r in rows] == [1, 5, 999]


def test_caps_row_count(tmp_path, monkeypatch):
    monkeypatch.setattr(at, "MAX_ALERTS", 3)
    path = _make_gzip_csv(
        tmp_path,
        [{"signature": f"s{i}"} for i in range(10)],
        ["signature"],
    )
    assert len(at._read_results(path)) == 3
