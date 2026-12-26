# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""build_schema_context: field names reach the prompt when only an index is picked."""

import copilot_schema as s


def _fake(monkeypatch, sourcetypes):
    calls = []
    monkeypatch.setattr(s, "list_indexes", lambda sk, user="": [{"index": "demo"}])
    monkeypatch.setattr(s, "list_sourcetypes", lambda sk, idx, user="": [{"sourcetype": st} for st in sourcetypes])

    def fields(sk, idx, st, use_cache=True, user=""):
        calls.append(st)
        return [{"field": f"{st.replace(':', '_')}_f{i}", "samples": ["v"]} for i in range(40)]

    monkeypatch.setattr(s, "list_fields", fields)
    return calls


def test_index_only_with_few_sourcetypes_sends_each_ones_fields(monkeypatch):
    calls = _fake(monkeypatch, ["pan:traffic", "linux_secure"])
    out = s.build_schema_context("SK", index="demo")
    assert calls == ["pan:traffic", "linux_secure"]
    assert "sourcetype=pan:traffic" in out and "sourcetype=linux_secure" in out
    assert "pan_traffic_f24" in out and "pan_traffic_f25" not in out  # capped per sourcetype


def test_index_only_with_many_sourcetypes_sends_no_fields(monkeypatch):
    calls = _fake(monkeypatch, [f"st{i}" for i in range(s.AUTO_FIELDS_MAX_SOURCETYPES + 1)])
    out = s.build_schema_context("SK", index="demo")
    assert calls == []
    assert "下的 sourcetype" in out


def test_picked_sourcetype_keeps_the_full_field_list(monkeypatch):
    calls = _fake(monkeypatch, ["pan:traffic", "linux_secure"])
    out = s.build_schema_context("SK", index="demo", sourcetype="pan:traffic")
    assert calls == ["pan:traffic"]
    assert "pan_traffic_f39" in out


def test_a_failing_field_lookup_does_not_drop_the_rest(monkeypatch):
    _fake(monkeypatch, ["a", "b"])

    def flaky(sk, idx, st, use_cache=True, user=""):
        if st == "a":
            raise RuntimeError("search failed")
        return [{"field": "ok_field", "samples": []}]

    monkeypatch.setattr(s, "list_fields", flaky)
    out = s.build_schema_context("SK", index="demo")
    assert "ok_field" in out and "sourcetype=a " not in out
