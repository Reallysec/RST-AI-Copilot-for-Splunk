# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Clearing a stored credential deletes it. Splunk refuses an empty password
(HTTP 400), so writing '' only logged an error for every cleared value."""
import pytest
from splunk import entity

import copilot_base
import copilot_gate
import copilot_secrets


class _Handler(copilot_gate.CopilotGate):
    def getSessionKey(self):
        return "sk"


STORES = {
    "handler": lambda k, v: _Handler()._store_encrypted_credential(k, v),
    "secrets": lambda k, v: copilot_secrets.store_secret("sk", k, v),
}


@pytest.fixture
def creds(monkeypatch):
    db: dict = {}

    def delete(_path, name, **_k):
        del db[name.strip(":")]

    def create(ent, **_k):
        if not ent["password"]:
            raise AssertionError("empty password sent to Splunk")
        db[ent.name] = ent["password"]

    class Ent(dict):
        def __init__(self, _path, name, contents=None, **_k):
            super().__init__(contents or {})
            self.name = name

    monkeypatch.setattr(entity, "deleteEntity", delete, raising=False)
    monkeypatch.setattr(entity, "setEntity", create, raising=False)
    monkeypatch.setattr(entity, "Entity", Ent, raising=False)
    monkeypatch.setattr(entity, "getEntities", lambda *a, **k: {
        n: {"username": n, "clear_password": v, "eai:acl": {"app": copilot_base.APP_NAME}}
        for n, v in db.items()}, raising=False)
    return db


@pytest.mark.parametrize("store", STORES.values(), ids=STORES)
def test_clear_deletes_without_error(creds, caplog, store):
    assert store("k", "1") is True and creds == {"k": "1"}
    assert store("k", "") is True and creds == {}
    assert store("k", "") is True          # nothing there: still cleared
    assert not caplog.records


@pytest.mark.parametrize("store", STORES.values(), ids=STORES)
def test_failed_clear_is_reported(creds, monkeypatch, store):
    store("k", "1")

    def refuse(*_a, **_k):
        raise RuntimeError("forbidden")
    monkeypatch.setattr(entity, "deleteEntity", refuse)
    assert store("k", "") is False
    assert creds == {"k": "1"}
