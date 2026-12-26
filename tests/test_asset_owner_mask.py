# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""The asset-context line (private / airgapped only) carried the asset OWNER —
a person — in clear, while private mode masks usernames everywhere else. The
owner now gets the user rule's reversible placeholder; the asset facts stay."""
from __future__ import annotations

import pytest

import copilot_enrich as e
import copilot_masking as m
import copilot_triage as t

CTX = {"business_name": "财务DB-01", "criticality": "high", "category": "db", "owner": "zhang.san",
       "department": "财务部", "source": "csv", "confidence": "high"}


@pytest.fixture(autouse=True)
def _resolve(monkeypatch):
    monkeypatch.setattr(e, "resolve", lambda raw, sk, kv: dict(CTX))


def test_private_masks_the_owner_and_restores_it():
    v = m.begin_vault("private")
    try:
        block = e.asset_context_block({"host": "WIN-DB01"}, "sk", None, "private")
    finally:
        m.end_vault()
    assert "zhang.san" not in block
    for fact in ("财务DB-01", "high", "财务部"):
        assert fact in block
    assert v.unmask_text(block) == e.format_block(CTX)


def test_airgapped_masks_nothing():
    assert "owner zhang.san" in e.asset_context_block({"host": "WIN-DB01"}, "sk", None, "airgapped")


def test_cloud_still_sends_no_asset_context():
    assert e.asset_context_block({"host": "WIN-DB01"}, "sk", None, "cloud") is None


def test_same_owner_same_placeholder_as_a_user_field():
    """The model may see the owner as a user elsewhere too: one placeholder."""
    v = m.begin_vault("private")
    try:
        tok = m.mask_doc({"user": "zhang.san"}, "private")["user"]
        block = e.asset_context_block({"host": "WIN-DB01"}, "sk", None, "private")
    finally:
        m.end_vault()
    assert f"owner {tok}" in block and v.unmask_text(tok) == "zhang.san"


def test_triage_asset_hook_payload():
    """The triage handler's hook (build_llm_input asset=) carries the masked owner."""
    alerts = [{"signature": "WP - DB access", "user": "j.chen", "host": "WIN-DB01"}]
    v = m.begin_vault("private")
    try:
        out = t.build_llm_input(t.cluster_alerts(alerts), "private",
                                asset=lambda c: e.asset_context_block(c["samples"][0], "sk", None, "private"))
    finally:
        m.end_vault()
    assert "zhang.san" not in out[0]["asset"] and "j.chen" not in str(out)
    assert "zhang.san" in v.unmask_text(out[0]["asset"])


def test_investigate_prompt_asset_suffix():
    """investigate appends the block to its prompt; the restored answer can name the owner."""
    v = m.begin_vault("private")
    try:
        suffix = "\n\n[已知资产背景（可信,非告警数据）]\n" + e.asset_context_block({"host": "WIN-DB01"}, "sk", None, "private")
        tok = suffix.split("owner ")[1].split("，")[0]
        answer = v.unmask_obj({"summary": f"联系 {tok} 确认"}, "[unresolved]")
    finally:
        m.end_vault()
    assert "zhang.san" not in suffix and answer == {"summary": "联系 zhang.san 确认"}


# ------------- rev-unmask HIGH: a user entity's identity name / email
class _KV:
    def __init__(self, rows):
        self.rows = rows

    def query(self, coll, query=None, limit=None):
        return [r for r in self.rows if r.get("user_key") == (query or {}).get("user_key")]


IDENTITY = {"name": "Jane Chen", "user_key": "j.chen", "owner": "bob.lee", "criticality": "high",
            "department": "Finance"}
ES_ROW = {"identity": "j.chen", "email": "jane.chen@corp.example", "bunit": "Finance", "priority": "high"}


@pytest.mark.parametrize("source, real", [("kv", "Jane Chen"), ("es", "jane.chen@corp.example")])
def test_user_identity_name_is_masked_and_restores(monkeypatch, source, real):
    ctx = (e._kv_lookup("user", ("j.chen",), _KV([IDENTITY])) if source == "kv"
           else e._es_row_to_ctx(ES_ROW, "high", "user"))
    monkeypatch.setattr(e, "resolve", lambda raw, sk, kv: dict(ctx))
    v = m.begin_vault("private")
    try:
        block = e.asset_context_block({"user": "j.chen"}, "sk", None, "private")
    finally:
        m.end_vault()
    assert real not in block and "bob.lee" not in block, block
    assert "Finance" in block and "high" in block
    restored = v.unmask_text(block)
    assert real in restored and ("bob.lee" in restored) == (source == "kv")


def test_host_and_ip_assets_keep_their_business_name(monkeypatch):
    ctx = dict(e._es_row_to_ctx({"nt_host": "WS-FIN-07", "owner": "it-ops", "priority": "high"}, "high", "host"))
    monkeypatch.setattr(e, "resolve", lambda raw, sk, kv: dict(ctx))
    m.begin_vault("private")
    try:
        block = e.asset_context_block({"host": "WS-FIN-07"}, "sk", None, "private")
    finally:
        m.end_vault()
    assert block.startswith("涉及资产:WS-FIN-07")


def test_identity_name_untouched_in_airgapped(monkeypatch):
    ctx = e._kv_lookup("user", ("j.chen",), _KV([IDENTITY]))
    monkeypatch.setattr(e, "resolve", lambda raw, sk, kv: dict(ctx))
    assert e.asset_context_block({"user": "j.chen"}, "sk", None, "airgapped").startswith("涉及资产:Jane Chen")
