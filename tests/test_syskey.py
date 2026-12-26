# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""System-key bridge (copilot_syskey) + the static wiring that depends on it."""

import json
import re
import stat
import sys
from pathlib import Path

import pytest
import splunk.rest as rest

import copilot_syskey as sk

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("SPLUNK_HOME", str(tmp_path))
    monkeypatch.setitem(sk._cache, "token", None)
    return tmp_path


def _req(proof, method="POST", token="SYS"):
    return json.dumps({"method": method, "system_authtoken": token, "form": [["proof", proof]]})


def test_identity_outside_splunkd(monkeypatch):
    monkeypatch.delenv("SPLUNK_HOME", raising=False)
    assert sk.system_key("caller") == "caller"


def test_client_sends_proof_and_caches(home, monkeypatch):
    calls = []

    def fake(path, **kw):
        calls.append((path, kw))
        return None, json.dumps({"token": "SYS"})
    monkeypatch.setattr(rest, "simpleRequest", fake)
    assert sk.system_key("caller") == "SYS"
    assert sk.system_key("caller") == "SYS"
    assert len(calls) == 1
    path, kw = calls[0]
    assert path == sk.ENDPOINT and kw["method"] == "POST" and kw["sessionKey"] == "caller"
    secret = (home / "var" / "run" / "rst_copilot" / "syskey.secret").read_text().strip()
    assert kw["postargs"]["proof"] == secret and len(secret) == 64
    if sys.platform != "win32":
        assert stat.S_IMODE((home / "var" / "run" / "rst_copilot" / "syskey.secret").stat().st_mode) == 0o600


def test_client_falls_back_to_caller_key(home, monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("bridge 403")
    monkeypatch.setattr(rest, "simpleRequest", boom)
    assert sk.system_key("caller") == "caller"
    assert sk._cache["token"] is None  # a failure is not cached


def test_bridge_hands_token_only_to_the_secret_holder(home):
    secret = sk._ensure_secret()
    h = sk.SysKeyHandler()
    ok = h.handle(_req(secret))
    assert ok["status"] == 200 and json.loads(ok["payload"]) == {"token": "SYS"}
    for bad in (_req("guess"), _req(""), _req(secret, method="GET")):
        r = h.handle(bad)
        assert r["status"] == 403 and "SYS" not in r["payload"]


def test_bridge_refuses_when_no_secret_exists(home):
    r = sk.SysKeyHandler().handle(_req(""))
    assert r["status"] == 403


def test_restmap_declares_bridge_with_system_auth():
    restmap = (ROOT / "default" / "restmap.conf").read_text(encoding="utf-8")
    block = restmap.split("[script:copilot_syskey]", 1)[1].split("\n[", 1)[0]
    assert "passSystemAuth = true" in block and "handler = copilot_syskey.SysKeyHandler" in block
    web = (ROOT / "default" / "web.conf").read_text(encoding="utf-8")
    assert "syskey" not in web  # never reachable through Splunk Web


def test_kv_and_secret_access_goes_through_system_key():
    """Raw KV / storage-passwords calls must take the system key, or analysts
    lose access the moment the collections are locked to admin."""
    pat = re.compile(r"""\[["']storage["'], ["']passwords["']\]|storage/collections/data""")
    for f in sorted((ROOT / "bin").glob("*.py")):
        src = f.read_text(encoding="utf-8")
        if f.name != "copilot_syskey.py" and pat.search(src):
            assert "system_key(" in src, f.name


def test_app_conf_and_secret_writes_use_system_key():
    """rst_copilot_admin has no Splunk write on the app, so every setEntity
    (copilot.conf stanzas, storage/passwords) must take the system key. The
    callers sit behind copilot_admin (WRITE_CAP / _gate_op)."""
    bad = [f"{f.name}:{i}" for f in sorted((ROOT / "bin").glob("*.py"))
           for i, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1)
           if "setEntity(" in line and "system_key(" not in line]
    assert not bad, bad


def test_collections_are_admin_only():
    meta = (ROOT / "metadata" / "default.meta").read_text(encoding="utf-8")
    stanzas = dict(re.findall(r"^\[([^\]]*)\]\n((?:(?!\[).*\n?)*)", meta, re.M))
    assert "read : [ admin, sc_admin ]" in stanzas["collections"]
    assert not [s for s in stanzas if s.startswith("collections/")]  # no per-collection widening
