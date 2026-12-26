# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Triage samples must keep the fields that say who / what (rc5 ent: the
24-field cap filled with count / date_* / host / punct from an alphabetical
`| fields *` row, every sample lost `user`, and the model invented one)."""
from __future__ import annotations

import copilot_triage as t


def _splunk_row(**extra):
    """A `| fields *` oneshot row: alphabetical, Splunk's date_* / punct included."""
    row = {"count": "4"}
    for k in ("hour", "mday", "minute", "month", "second", "wday", "year", "zone"):
        row[f"date_{k}"] = "1"
    row.update({"dest": "WS-HR-02", "first_seen": "1", "host": "172.17.0.1", "index": "rst_wp_notable",
                "last_seen": "2", "linecount": "1", "mitre": "benign", "punct": "--::+:_=",
                "rule_name": "WP - User Logon Failures (Password Expiry)",
                "search_name": "WP - User Logon Failures (Password Expiry)", "severity": "low",
                "signature": "WP - User Logon Failures (Password Expiry)", "source": "wp_detection",
                "sourcetype": "wp:alert", "src": "10.10.22.41", "splunk_server": "x",
                "summary": "expired password", "timeendpos": "9", "timestartpos": "0", "user": "m.zhang"})
    row.update(extra)
    return dict(sorted(row.items()))


def test_user_survives_the_field_cap():
    sample = t._trim_sample(_splunk_row())
    assert sample["user"] == "m.zhang"
    assert list(sample)[0] == "user"
    assert len(sample) <= t.SAMPLE_FIELD_CAP


def test_splunk_noise_fields_are_dropped():
    sample = t._trim_sample(_splunk_row())
    assert not any(k.startswith("date_") for k in sample)
    for k in ("punct", "linecount", "splunk_server", "timestartpos", "timeendpos"):
        assert k not in sample


def test_many_custom_fields_still_keep_the_key_ones():
    row = _splunk_row(**{f"zz_extra_{i:02d}": "v" for i in range(40)})
    sample = t._trim_sample(row)
    for k in ("user", "src", "dest", "signature", "severity", "summary"):
        assert k in sample
    assert len(sample) == t.SAMPLE_FIELD_CAP


def test_clusters_carry_the_user_in_their_samples():
    clusters = t.cluster_alerts([_splunk_row()])
    assert clusters[0]["samples"][0]["user"] == "m.zhang"


def test_eventtype_and_tags_follow_the_key_fields():
    row = _splunk_row(eventtype="failed_login", **{"tag": "authentication", "tag::eventtype": "auth",
                                                   **{f"zz_extra_{i:02d}": "v" for i in range(40)}})
    sample = t._trim_sample(row)
    keys = list(sample)
    assert {"eventtype", "tag", "tag::eventtype"} <= set(keys)
    assert keys.index("eventtype") > keys.index("summary")          # after the priority fields
    assert not any(k.startswith("zz_extra") for k in keys[:keys.index("tag::eventtype")])
