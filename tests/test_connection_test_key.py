# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Connection tests that reuse a STORED api key may only target a saved base_url;
a freshly typed key may go anywhere (else the delegated admin role could send
the stored key to a host it controls)."""
from __future__ import annotations

import pytest
from splunk import admin

import copilot_config
import copilot_embeddings as emb
import copilot_providers as prov
import copilot_settings_handler as H
from copilot_coded import CodedValueError


def test_require_saved_base_url():
    copilot_config.require_saved_base_url("https://a.example/v1/", "https://a.example/v1")
    copilot_config.require_saved_base_url("", "https://a.example/v1")  # blank -> saved one is used
    copilot_config.require_saved_base_url("https://b.example", "https://a.example", "https://b.example")
    with pytest.raises(CodedValueError) as ei:
        copilot_config.require_saved_base_url("https://evil.example", "https://a.example")
    assert ei.value.code == "test_url_needs_key"
    with pytest.raises(CodedValueError):
        copilot_config.require_saved_base_url("https://evil.example", "")


class _Client:
    def __init__(self, sent):
        self.sent = sent

    def ping(self):
        pass


@pytest.fixture
def provider_env(monkeypatch):
    sent = []
    monkeypatch.setattr(prov, "load_provider_metas", lambda sk: [{"id": "p1", "base_url": "https://saved.example/v1"}])
    monkeypatch.setattr(prov, "get_secret", lambda sk, name: "STORED")
    monkeypatch.setattr(copilot_config, "make_client",
                        lambda cfg, **k: sent.append(cfg) or _Client(sent))
    return sent


def test_provider_stored_key_foreign_url_rejected(provider_env):
    with pytest.raises(CodedValueError):
        prov.test_provider("sk", {"id": "p1", "base_url": "https://evil.example", "model": "m", "api_key": "__keep__"})
    assert provider_env == []


def test_provider_stored_key_saved_url_ok(provider_env):
    assert prov.test_provider("sk", {"id": "p1", "base_url": "https://saved.example/v1", "model": "m"})["ok"]
    assert provider_env[0]["api_key"] == "STORED"


def test_provider_fresh_key_any_url_ok(provider_env):
    assert prov.test_provider("sk", {"id": "p1", "base_url": "https://other.example", "model": "m",
                                     "api_key": "NEW"})["ok"]


def test_embeddings_stored_key_foreign_url_rejected(monkeypatch):
    monkeypatch.setattr(emb, "read_settings", lambda sk: {"base_url": "https://emb.example/v1"})
    monkeypatch.setattr(copilot_config, "load_llm_config", lambda sk, validate=True: {"base_url": "https://llm.example"})
    monkeypatch.setattr(emb, "_resolve_api_key", lambda sk, k: "STORED")
    sent = []
    monkeypatch.setattr(emb, "embed", lambda sk, texts, cfg=None, user=None: sent.append(cfg) or [[0.1, 0.2]])
    with pytest.raises(CodedValueError):
        emb.test("sk", {"base_url": "https://evil.example", "model": "m", "api_key": ""})
    assert sent == []
    # either saved address (dedicated embeddings URL or the LLM one) is fine
    assert emb.test("sk", {"base_url": "https://emb.example/v1", "model": "m", "api_key": ""})["ok"]
    assert emb.test("sk", {"base_url": "https://llm.example", "model": "m", "api_key": ""})["ok"]
    assert emb.test("sk", {"base_url": "https://evil.example", "model": "m", "api_key": "NEW"})["ok"]


class _Conf:
    def __init__(self):
        self.data = {}

    def append(self, k, v):
        self.data[k] = v


def _llm_test(monkeypatch, args):
    sent = []
    monkeypatch.setattr(H, "load_llm_config", lambda sk, validate=True: {
        "base_url": "https://saved.example/v1", "model": "m", "api_key": "STORED"})
    monkeypatch.setattr(H, "make_client", lambda cfg, **k: sent.append(cfg) or _Client(sent))
    h = H.CopilotSettingsHandler.__new__(H.CopilotSettingsHandler)
    h.getSessionKey = lambda: "sk"
    h.callerArgs = type("A", (), {"data": {"op": ["test"], **{k: [v] for k, v in args.items()}}})()
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    return conf["result"].data, sent


def test_llm_test_stored_key_foreign_url_rejected(monkeypatch):
    with pytest.raises(admin.ArgValidationException) as ei:
        _llm_test(monkeypatch, {"base_url": "https://evil.example", "api_key": "__keep__"})
    assert isinstance(ei.value.__cause__, CodedValueError)


def test_llm_test_saved_url_or_fresh_key_ok(monkeypatch):
    out, sent = _llm_test(monkeypatch, {"model": "m2"})
    assert out["ok"] == "true" and sent[0]["api_key"] == "STORED"
    out, sent = _llm_test(monkeypatch, {"base_url": "https://evil.example", "api_key": "NEW"})
    assert out["ok"] == "true" and sent[0]["api_key"] == "NEW"


# Save has the same hole: save a foreign base_url without a key, and the next
# real call (or a "test" against the now-saved URL) ships the stored key there.

def test_provider_save_stored_key_foreign_url_rejected(monkeypatch, provider_env):
    writes = []
    monkeypatch.setattr(prov, "_conf_write", lambda sk, st, conf: writes.append(conf))
    with pytest.raises(CodedValueError):
        prov.save_provider("sk", {"id": "p1", "base_url": "https://evil.example", "model": "m"})
    assert writes == []
    prov.save_provider("sk", {"id": "p1", "base_url": "https://saved.example/v1", "model": "m2"})
    monkeypatch.setattr(prov, "store_secret", lambda *a: None)
    prov.save_provider("sk", {"id": "p1", "base_url": "https://new.example", "model": "m", "api_key": "NEW"})
    assert len(writes) == 2


def test_embeddings_save_stored_key_foreign_url_rejected(monkeypatch):
    saved = []
    monkeypatch.setattr(emb.entity, "getEntity", lambda *a, **k: {"base_url": "https://emb.example/v1"})
    monkeypatch.setattr(emb.entity, "setEntity", lambda e, **k: saved.append(e))
    monkeypatch.setattr(emb, "system_key", lambda sk: sk)
    monkeypatch.setattr(copilot_config, "load_llm_config", lambda sk, validate=True: {"base_url": "https://llm.example"})
    monkeypatch.setattr(emb, "_resolve_api_key", lambda sk, k: "STORED")
    with pytest.raises(CodedValueError):
        emb.save_config("sk", {"base_url": "https://evil.example", "model": "m"})
    assert saved == []
    emb.save_config("sk", {"base_url": "https://llm.example", "model": "m"})
    monkeypatch.setattr(emb, "store_secret", lambda *a: None)
    emb.save_config("sk", {"base_url": "https://evil.example", "model": "m", "api_key": "NEW"})
    monkeypatch.setattr(emb, "_resolve_api_key", lambda sk, k: "")  # no key on file: any URL
    emb.save_config("sk", {"base_url": "https://other.example", "model": "m"})
    assert len(saved) == 3


def test_llm_save_stored_key_foreign_url_rejected(monkeypatch):
    saved = []
    monkeypatch.setattr(H, "load_llm_config", lambda sk, validate=True: {
        "base_url": "https://saved.example/v1", "api_key": "STORED"})
    monkeypatch.setattr(H, "save_llm_conf", lambda sk, f: saved.append(f))
    monkeypatch.setattr(H, "read_settings", lambda sk: {})
    h = H.CopilotSettingsHandler.__new__(H.CopilotSettingsHandler)
    h.getSessionKey = lambda: "sk"

    def save(args):
        h.callerArgs = type("A", (), {"data": {k: [v] for k, v in args.items()}})()
        h.handleCreate({"result": _Conf()})

    with pytest.raises(admin.ArgValidationException):
        save({"base_url": "https://evil.example", "api_key": "__keep__"})
    assert saved == []
    save({"base_url": "https://saved.example/v1/", "model": "m2"})
    monkeypatch.setattr(H, "store_api_key", lambda sk, k: None)
    save({"base_url": "https://evil.example", "api_key": "NEW"})
    assert len(saved) == 2


def test_keyless_new_provider_writes_no_stanza(monkeypatch):
    """A rejected save (no key on file, none supplied) must not leave a keyless
    [llm_provider:<id>] stanza behind (audit M: renaming a provider did)."""
    writes = []
    monkeypatch.setattr(prov, "load_provider_metas", lambda sk: [])
    monkeypatch.setattr(prov, "get_secret", lambda sk, name: None)
    monkeypatch.setattr(prov, "_conf_write", lambda sk, st, conf: writes.append(st))
    with pytest.raises(CodedValueError):
        prov.save_provider("sk", {"id": "backup2", "base_url": "https://x.example/v1", "model": "m"})
    assert writes == []
