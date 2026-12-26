# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""rc6 ent: a triage cluster keyed on `user` sent its entity `j.chen` to the
LLM in clear (content masking only), next to the samples' `j.***n#1`; the
model wrote `j.chen#1`. Cluster keys are now masked by their field; a doubled
own number restores once; a real value with a #N stuck on it is refused."""
from __future__ import annotations

import json

import pytest

import copilot_masking as m
import copilot_triage as t

ALERTS = [
    {"signature": "WP - Suspicious PowerShell Download", "user": "j.chen", "dest": "WS-FIN-07"},
    {"signature": "WP - Mailbox rule", "email": "mwong@corp.example", "dest": "EXCH01"},
    {"signature": "WP - Service account logon", "account": "svc_backup", "host": "FILE01"},
    {"signature": "WP - Src user", "src_user": "kli_adm", "dest": "DC01"},
    {"signature": "WP - Brute force", "src_ip": "10.10.20.57", "user": "deploy"},
]
REALS = ("j.chen", "mwong@corp.example", "svc_backup", "kli_adm", "10.10.20.57", "deploy")


def _llm_input(mode):
    """What every triage path (handler, auto-triage, MCP) sends for clusters."""
    v = m.begin_vault(mode)
    try:
        return v, t.build_llm_input(t.cluster_alerts(ALERTS), mode)
    finally:
        m.end_vault()


@pytest.mark.parametrize("mode", ["cloud", "private"])
def test_no_real_value_reaches_the_llm_payload(mode):
    _v, payload = _llm_input(mode)
    text = json.dumps(payload, ensure_ascii=False)
    for real in REALS:
        assert real not in text, (real, text)


@pytest.mark.parametrize("mode", ["cloud", "private"])
def test_a_user_entity_gets_the_same_placeholder_as_its_samples(mode):
    v, payload = _llm_input(mode)
    first = payload[0]
    assert first["entity"] == first["samples"][0]["user"]
    assert v.unmask_text(first["entity"]) == "j.chen"


def test_a_group_by_signature_is_masked_as_pairs():
    m.begin_vault("private")
    try:
        c = t.cluster_alerts(ALERTS[:1], group_by=["user", "dest"])[0]
        keys = t.mask_cluster_keys(c, "private")
        assert "j.chen" not in keys["signature"] and "dest=WS-FIN-07" in keys["signature"]
    finally:
        m.end_vault()


def test_all_three_triage_paths_use_the_one_builder():
    """Nothing but copilot_triage.build_llm_input assembles the triage payload."""
    import pathlib
    root = pathlib.Path(m.__file__).parent
    for f in ("copilot_triage_handler.py", "copilot_autotriage.py", "ee/mcp_tools.py"):
        if not (root / f).exists():  # ee/ is absent in the open-source tree
            continue
        src = (root / f).read_text(encoding="utf-8")
        assert "llm_input = build_llm_input(" in src, f
        assert "mask_cluster_keys" not in src and '"samples": [mask_doc' not in src, f
    others = [p.name for p in root.glob("*.py")
              if p.name != "copilot_triage.py" and "mask_cluster_keys(" in p.read_text(encoding="utf-8")]
    assert others == [], others


def test_builder_shape_and_asset_hook():
    m.begin_vault("cloud")
    try:
        clusters = t.cluster_alerts(ALERTS)
        out = t.build_llm_input(clusters, "cloud", asset=lambda c: "crit: high" if c["entity"] == "j.chen" else None)
    finally:
        m.end_vault()
    assert [sorted(e) for e in out][0] == ["asset", "cluster_id", "count", "entity", "samples", "signature"]
    assert all("asset" not in e for e in out[1:])
    assert all(len(e["samples"]) <= t.LLM_SAMPLES_PER_CLUSTER for e in out)


# ---------------------------------------------- doubled / mixed numbers
@pytest.fixture
def vault():
    v = m.begin_vault("private")
    m.mask_doc({"user": "j.chen", "src_ip": "10.1.2.3"}, "private")     # j.***n#1, 10.1.x.x#1
    yield v
    m.end_vault()


@pytest.mark.parametrize("text, expect", [
    ("check if user j.***n#1#1 initiated", "check if user j.chen initiated"),
    ("user J.***N#1#1#1 x", "user j.chen x"),
    ("from 10.1.x.x#1#1 ok", "from 10.1.2.3 ok"),
    ("user j.***n#1#2 x", "user j.***n [unresolved] x"),     # which one? never guess
])
def test_repeated_numbers(vault, text, expect):
    assert vault.unmask_text(text, "[unresolved]") == expect


def test_repeated_numbers_in_spl(vault):
    assert vault.unmask_spl('search user="j.***n#1#1"') == 'search user="j.chen"'
    out = vault.unmask_spl("search user=j.***n#1#2")
    assert out == "search user=j.***n" and vault.unresolved(out) == ["j.***n"]


# ------------------------------------------------- run_spl guard (c)
@pytest.mark.parametrize("spl, bad", [
    ('search user="j.chen#1"', ["j.chen#1"]),
    ("search user=J.CHEN#2 | stats count", ["J.CHEN#2"]),
    ('search user="j.chen" | eval x="#1"', []),
    ("search src=10.1.2.3 port#22", []),
])
def test_unresolved_refuses_a_real_value_with_a_number(vault, spl, bad):
    assert vault.unresolved(spl) == bad


# ------------------------------- rev-unmask: named field/value pairs (Med)
@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("doc, key, real", [
    ({"subject_field": "user", "subject_value": "mwong_ops"}, "subject_value", "mwong_ops"),
    ({"entity_field": "user", "entity": "kli_adm"}, "entity", "kli_adm"),
    ({"signature_field": "account", "signature": "svc_backup"}, "signature", "svc_backup"),
    ({"field": "user", "value": "jdoe9", "count": 3}, "value", "jdoe9"),
    ({"field": "src_ip", "value": "10.1.2.3"}, "value", "10.1.2.3"),
    ({"top": [{"field": "email", "value": "a.b@corp.example"}]}, None, "a.b@corp.example"),
])
def test_a_value_named_by_a_sibling_field_is_masked_by_that_field(mode, doc, key, real):
    v = m.begin_vault(mode)
    try:
        out = m.mask_doc(doc, mode)
    finally:
        m.end_vault()
    assert real not in json.dumps(out, ensure_ascii=False), out
    assert v.unmask_obj(out) == doc


def test_named_pairs_leave_non_sensitive_fields_and_group_by_lists_alone():
    m.begin_vault("cloud")
    try:
        assert m.mask_doc({"field": "host", "value": "WS-FIN-07"}, "cloud") == {"field": "host", "value": "WS-FIN-07"}
        gb = {"signature_field": "user, dest", "signature": "user=j.chen | dest=WS-FIN-07"}
        out = m.mask_doc(gb, "cloud")
        assert "j.chen" not in out["signature"] and "dest=WS-FIN-07" in out["signature"]
    finally:
        m.end_vault()


# ----------------------------------- rev-unmask: custom user field names (Low)
@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("field", ["UserId", "userId", "user_id", "userid", "USER_ID", "actor", "Actor",
                                   "principal", "principalName", "principal_name", "initiator", "Initiator"])
def test_custom_user_field_names(mode, field):
    v = m.begin_vault(mode)
    try:
        out = m.mask_doc({field: "jdoe9"}, mode)
        txt = m.mask_text(f"ok {field}=kli_adm9 done", mode) if "id" not in field.lower() else None
    finally:
        m.end_vault()
    assert out[field] != "jdoe9" and v.unmask_text(out[field]) == "jdoe9"
    if txt is not None:
        assert "kli_adm9" not in txt


@pytest.mark.parametrize("field", ["user_agent", "userAgentString", "principal_id_type", "actor_type"])
def test_lookalike_custom_names_stay(field):
    assert m.mask_doc({field: "Mozilla"}, "cloud") == {field: "Mozilla"}
