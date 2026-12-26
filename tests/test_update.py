# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Online update: the signer and the verifier agree, and nothing unverified installs."""
import base64
import hashlib
import json
import os
import types

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import copilot_update as up


def _sign(manifest: dict, private_pem: bytes) -> str:
    """What scripts/sign_token.py does, with a key from memory."""
    key = serialization.load_pem_private_key(private_pem, password=None)
    payload = json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    payload_b64 = base64.b64encode(payload.encode("utf-8")).decode("ascii")
    sig = key.sign(payload_b64.encode("ascii"),
                   padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                   hashes.SHA256())
    return payload_b64 + "." + base64.b64encode(sig).decode("ascii")


signer = types.SimpleNamespace(sign=_sign)


def _keypair():
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.PEM,
                                      serialization.PublicFormat.SubjectPublicKeyInfo)
    return priv, pub


def _manifest(**over):
    m = {"app_id": up.APP_ID, "release_version": "2.0.0", "min_upgrade_from": "",
         "min_updater_version": 0, "created_at": "",
         "artifacts": [{"kind": "spl-fallback", "sha256": "a" * 64, "size": 10},
                       {"kind": "spl-selfcontained", "sha256": "b" * 64, "size": 20}]}
    m.update(over)
    return m


def test_signed_manifest_verifies_and_picks_variant():
    priv, pub = _keypair()
    token = signer.sign(_manifest(), priv)
    assert up.verify_manifest(token, [pub], "selfcontained") == {
        "version": "2.0.0", "kind": "spl-selfcontained", "sha256": "b" * 64, "size": 20, "notes": []}


def test_wrong_key_wrong_app_missing_variant_rejected():
    priv, pub = _keypair()
    _, other = _keypair()
    with pytest.raises(ValueError, match="签名"):
        up.verify_manifest(signer.sign(_manifest(), priv), [other], "fallback")
    with pytest.raises(ValueError, match="不属于"):
        up.verify_manifest(signer.sign(_manifest(app_id="rst_elastic_ai_copilot"), priv), [pub], "fallback")
    with pytest.raises(ValueError, match="spl-fallback"):
        up.verify_manifest(signer.sign(_manifest(artifacts=[]), priv), [pub], "fallback")


def test_parse_version():
    assert up.parse_version("2.0.0") > up.parse_version("1.9.2-dev") > up.parse_version("1.9.1")
    assert up.parse_version("garbage") == ()


def test_download_checks_size_and_hash(tmp_path):
    src = tmp_path / "src.spl"
    src.write_bytes(b"x" * 100)
    url = src.as_uri()
    sha = hashlib.sha256(b"x" * 100).hexdigest()
    dest = str(tmp_path / "out.spl")
    up.download(url, sha, 100, dest)
    assert os.path.getsize(dest) == 100
    os.remove(dest)
    for bad_sha, bad_size in ((sha, 99), ("0" * 64, 100), (sha, 101)):
        with pytest.raises(ValueError):
            up.download(url, bad_sha, bad_size, dest)
        assert not os.path.exists(dest) and not os.path.exists(dest + ".part")


def test_download_http_error_is_coded(tmp_path, monkeypatch):
    import urllib.error

    from copilot_coded import coded_fields, render

    def boom(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)

    monkeypatch.setattr(up.urllib.request, "urlopen", boom)
    dest = str(tmp_path / "out.spl")
    with pytest.raises(ValueError) as ei:
        up.download("https://example.invalid/x.spl", "0" * 64, 1, dest)
    f = coded_fields(ei.value, fallback_code="update_internal_error")
    assert f["error_code"] == "update_download_http" and f["error_params"] == {"status": 404}
    assert "HTTP 404" in f["error"] and "Releases" in f["error"]
    en = render(f["error_code"], f["error_params"], "en")
    assert en.startswith("Downloading the package failed (HTTP 404).") and "Upgrade app" in en
    assert not os.path.exists(dest) and not os.path.exists(dest + ".part")


@pytest.mark.parametrize("exc", [TimeoutError("timed out"), ConnectionResetError("reset")])
def test_download_midstream_network_error_is_coded(tmp_path, monkeypatch, exc):
    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n):
            raise exc

    monkeypatch.setattr(up.urllib.request, "urlopen", lambda req, timeout: Resp())
    dest = str(tmp_path / "out.spl")
    with pytest.raises(ValueError) as ei:
        up.download("https://example.invalid/x.spl", "0" * 64, 1, dest)
    assert ei.value.code == "update_source_unreachable"
    assert not os.path.exists(dest) and not os.path.exists(dest + ".part")


def test_ready_package_rehashes(tmp_path, monkeypatch):
    monkeypatch.setenv("SPLUNK_HOME", str(tmp_path))
    pkg = os.path.join(up.state_dir(), "p.spl")
    with open(pkg, "wb") as f:
        f.write(b"pkg")
    s = {"phase": "ready", "package": pkg, "sha256": hashlib.sha256(b"pkg").hexdigest()}
    assert up.ready_package(s) == pkg
    with open(pkg, "ab") as f:
        f.write(b"!")
    with pytest.raises(ValueError, match="改动"):
        up.ready_package(s)
    with pytest.raises(ValueError):
        up.ready_package({**s, "package": str(tmp_path / "elsewhere.spl")})
    with pytest.raises(ValueError):
        up.ready_package({**s, "phase": "downloading"})


def test_backup_is_owner_only_and_the_only_one(tmp_path, monkeypatch):
    import stat
    import tarfile
    app = tmp_path / "app"
    (app / "local").mkdir(parents=True)
    (app / "local" / "copilot.conf").write_text("[llm]\n")
    monkeypatch.setattr(up, "APP_DIR", str(app))
    monkeypatch.setattr(up, "state_dir", lambda: str(tmp_path))
    (tmp_path / "backup-old-1.0.0.spl").write_text("x")
    modes = []
    real = os.open
    monkeypatch.setattr(up.os, "open", lambda p, f, mode=0o777: modes.append(mode) or real(p, f, mode))
    for _ in range(2):  # a second run of the same version replaces the file
        out = up.backup("2.0.0")
    assert set(modes) == {0o600} and [p.name for p in tmp_path.glob("backup-*")] == [os.path.basename(out)]
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
    with tarfile.open(out) as t:
        assert any(n.endswith("local/copilot.conf") for n in t.getnames())


def test_prune_install_leftovers(tmp_path, monkeypatch):
    for d in ("default", "default.old.20261001-183659", "default.old.20261002-090000", "local"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "app.conf").write_text("x")
    monkeypatch.setattr(up, "APP_DIR", str(tmp_path))
    up.prune_install_leftovers()
    assert sorted(os.listdir(tmp_path)) == ["default", "local"]


def test_default_base_matches_conf_default():
    conf = os.path.join(os.path.dirname(__file__), os.pardir, "default", "copilot.conf")
    with open(conf, encoding="utf-8") as f:
        line = next(ln for ln in f if ln.startswith("release_base_url"))
    assert line.split("=", 1)[1].strip() == up.DEFAULT_BASE


# ---- [update] enabled: the Splunkbase package turns the updater off ----------

@pytest.mark.parametrize("conf, on", [
    ({"enabled": "1"}, True), ({"enabled": " True "}, True), ({"enabled": "on"}, True),
    ({"enabled": "0"}, False), ({"enabled": "false"}, False),
    ({"enabled": "1 # typo"}, False), ({"enabled": ""}, False), ({}, False),  # fail closed
])
def test_update_enabled_only_on_explicit_yes(conf, on):
    import copilot_update_handler as uh
    assert uh.update_enabled(conf) is on


def test_conf_default_ships_updater_on():
    import configparser
    conf = configparser.ConfigParser(interpolation=None, strict=False)
    conf.read(os.path.join(os.path.dirname(__file__), os.pardir, "default", "copilot.conf"), encoding="utf-8")
    import copilot_update_handler as uh
    assert uh.update_enabled(dict(conf["update"]))


class _Args:
    def __init__(self, **kw):
        self.data = {k: [v] for k, v in kw.items()}


class _Result:
    def __init__(self):
        self.fields = {}

    def append(self, k, v):
        self.fields[k] = v


def _handler(monkeypatch, update_conf, **args):
    import splunk.entity as entity

    import copilot_update_handler as uh

    def get_entity(path, name, **_k):
        if name == "update":
            if update_conf is None:
                raise RuntimeError("conf lookup failed")
            return dict(update_conf)
        return {}
    monkeypatch.setattr(entity, "getEntity", get_entity)
    calls = []
    monkeypatch.setattr(up, "check", lambda base: calls.append(("check", base)) or {"none": True})
    monkeypatch.setattr(up, "start_job", lambda *a: calls.append(("start_job",) + a))
    monkeypatch.setattr(up, "read_state", lambda: None)
    monkeypatch.setattr(up, "current_version", lambda: "2.0.14")
    h = uh.CopilotUpdateHandler.__new__(uh.CopilotUpdateHandler)
    h.getSessionKey = lambda: "sk"
    h._require_capability = lambda cap: None
    h.callerArgs = _Args(**args)
    h.userName = "admin"
    return h, calls


@pytest.mark.parametrize("update_conf", [{"enabled": "0"}, {"enabled": "maybe"}, None])
def test_disabled_updater_never_checks_downloads_or_installs(monkeypatch, update_conf):
    from copilot_api_errors import ApiError
    h, calls = _handler(monkeypatch, update_conf)
    ci = {"result": _Result()}
    h.handleList(ci)
    status = json.loads(ci["result"].fields["status"])
    assert status["blocked"] == "splunkbase" and status["offer"] is None
    for op in ("download", "install", "restart"):
        h.callerArgs = _Args(op=op)
        with pytest.raises(ApiError) as e:
            h.handleCreate({"result": _Result()})
        assert e.value.code == "update_disabled"
    assert calls == []


def test_enabled_updater_still_checks(monkeypatch):
    h, calls = _handler(monkeypatch, {"enabled": "1", "release_base_url": "https://mirror.example/releases"})
    ci = {"result": _Result()}
    h.handleList(ci)
    status = json.loads(ci["result"].fields["status"])
    assert status["blocked"] is None
    assert calls == [("check", "https://mirror.example/releases")]


def test_disabled_updater_hides_a_leftover_github_job(monkeypatch):
    h, _calls = _handler(monkeypatch, {"enabled": "0"})
    monkeypatch.setattr(up, "read_state", lambda: {"phase": "failed", "error": "old"})
    ci = {"result": _Result()}
    h.handleList(ci)
    assert json.loads(ci["result"].fields["status"])["job"] is None


def test_release_key_is_built_in_and_is_not_the_license_key():
    """Online update trusts the constant only: app.conf is editable over REST."""
    import base64
    import configparser
    import copilot_signed_token
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.read(os.path.join(up.APP_DIR, "default", "app.conf"), encoding="utf-8")
    shipped = base64.b64decode(cp["license"]["public_key_pem"])
    assert up._trusted_pems() == list(copilot_signed_token.RELEASE_PUBLIC_KEYS)
    license_key = serialization.load_pem_public_key(shipped).public_numbers()
    keys = [serialization.load_pem_public_key(k).public_numbers() for k in up._trusted_pems()]
    assert keys and license_key not in keys


@pytest.mark.parametrize("token", ["", "abc", "a.b.c", "YQ==.!!", "\u4e2d.YQ=="])
def test_malformed_manifest_token_is_a_coded_error(token):
    with pytest.raises(ValueError) as ei:
        up.verify_manifest(token, up._trusted_pems(), "fallback")
    assert ei.value.code == "update_manifest_bad_signature"
