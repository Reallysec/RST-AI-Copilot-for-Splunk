# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""三档角色闸门：viewer / analyst / admin × 读 / 写 / 管理（copilot_base._gate_op）。"""

import json
import re
from pathlib import Path

import pytest
import splunk.entity as entity

import copilot_base
from copilot_api_errors import ApiError

VIEWER = {"copilot_use"}
ANALYST = VIEWER | {"copilot_write"}
ADMIN = ANALYST | {"copilot_admin"}


def _handler(caps, monkeypatch, fail=False):
    def fake(*_a, **_k):
        if fail:
            raise RuntimeError("splunkd down")
        return {"context": {"capabilities": sorted(caps)}}
    monkeypatch.setattr(entity, "getEntities", fake)
    h = copilot_base.CopilotBaseHandler()
    h.getSessionKey = lambda: "sk"
    return h


def _code(exc):
    return json.loads(str(exc))["code"]


@pytest.mark.parametrize("caps, op, ok", [
    (VIEWER, "search", True), (VIEWER, "add", False), (VIEWER, "delete", False),
    (ANALYST, "search", True), (ANALYST, "add", True), (ANALYST, "delete", False),
    (ADMIN, "search", True), (ADMIN, "add", True), (ADMIN, "delete", True),
])
def test_three_tiers(caps, op, ok, monkeypatch):
    h = _handler(caps, monkeypatch)
    if ok:
        h._gate_op(op, admin=("delete",), write=("add",))
    else:
        with pytest.raises(ApiError) as ei:
            h._gate_op(op, admin=("delete",), write=("add",))
        assert _code(ei.value) == "forbidden"


def test_lookup_failure_fails_closed(monkeypatch):
    h = _handler(ADMIN, monkeypatch, fail=True)
    with pytest.raises(ApiError):
        h._require_capability(copilot_base.CAP_WRITE)
    h._gate_op("search", write=("add",))  # reads still pass


def test_admin_role_implies_all_caps_even_without_capability_list(monkeypatch):
    """Free 许可 / auth 关闭时 capabilities 为空但 roles=['admin']。"""
    monkeypatch.setattr(entity, "getEntities", lambda *a, **k: {"c": {"capabilities": [], "roles": ["admin"]}})
    h = copilot_base.CopilotBaseHandler()
    h.getSessionKey = lambda: "sk"
    h._require_capability(copilot_base.CAP_ADMIN)


def test_capabilities_cached_per_request(monkeypatch):
    calls = []
    monkeypatch.setattr(entity, "getEntities",
                        lambda *a, **k: calls.append(1) or {"c": {"capabilities": ["copilot_use"]}})
    h = copilot_base.CopilotBaseHandler()
    h.getSessionKey = lambda: "sk"
    h._capabilities(); h._capabilities()
    assert len(calls) == 1


def test_authorize_conf_declares_three_roles():
    conf = (Path(__file__).resolve().parent.parent / "default" / "authorize.conf").read_text(encoding="utf-8")
    for stanza in ("capability::copilot_use", "capability::copilot_write", "capability::copilot_admin",
                   "role_rst_copilot_viewer", "role_rst_copilot_analyst", "role_rst_copilot_admin"):
        assert f"[{stanza}]" in conf
    admin_block = conf.split("[role_admin]", 1)[1].split("[", 1)[0]
    assert all(f"{c} = enabled" in admin_block for c in ("copilot_use", "copilot_write", "copilot_admin"))


def test_every_write_handler_is_gated():
    """有 POST 写语义的 handler 要么 WRITE_CAP 提到 admin，要么 handleCreate 里查 capability。
    （restmap [admin_external] 的 capability.write splunkd 不认，不算数。）"""
    root = Path(__file__).resolve().parent.parent
    # 只写调用者自己数据、或纯查询的 POST：viewer 也能用
    viewer_ok = {"copilot_nl2spl", "copilot_preview", "copilot_explain", "copilot_fields", "copilot_feedback",
                 "copilot_favorites", "copilot_conversations", "copilot_state", "copilot_platform",
                 "copilot_progress", "copilot_analysis", "copilot_audit", "copilot_usage", "copilot_llm_health"}
    for f in sorted((root / "bin").glob("copilot_*_handler.py")):
        name = f.stem.replace("_handler", "")
        src = f.read_text(encoding="utf-8")
        if "def handleCreate" not in src or name in viewer_ok:
            continue
        assert "WRITE_CAP = copilot_base.CAP_ADMIN" in src or "_require_capability(" in src \
            or "_gate_op(" in src, name


def test_restmap_has_no_ignored_admin_external_capabilities():
    """splunkd 不执行 [admin_external] 下的 capability.*（restmap.conf.spec），留着只会误导。"""
    restmap = (Path(__file__).resolve().parent.parent / "default" / "restmap.conf").read_text(encoding="utf-8")
    for block in restmap.split("[admin_external:")[1:]:
        body = block.split("\n[", 1)[0]
        assert not re.search(r"^capability", body, re.M), block.split("]", 1)[0]


def test_every_handler_requires_copilot_use():
    """copilot_use 由 splunkd 按 handler 报回的 capabilityRead/Write 执行：所有
    handler 都得继承 CopilotBaseHandler，否则没角色的 `user` 也能调（也不占席位）。"""
    root = Path(__file__).resolve().parent.parent
    for f in sorted((root / "bin").glob("copilot_*_handler.py")):
        src = f.read_text(encoding="utf-8")
        assert re.search(r"^class \w+\(copilot_base\.CopilotBaseHandler\)", src, re.M), f.name
    h = copilot_base.CopilotBaseHandler()
    assert (h.capabilityRead, h.capabilityWrite) == ("copilot_use", "copilot_use")


def test_execute_runs_as_the_session_user_not_the_namespace_owner(monkeypatch):
    """The UI calls /servicesNS/nobody/…, so MConfigHandler.userName is 'nobody'
    for everyone; per-user data must key on the authenticated user."""
    import splunk.admin as admin
    seen = []
    monkeypatch.setattr(admin.MConfigHandler, "execute", lambda self, ci: seen.append(self.userName),
                        raising=False)
    monkeypatch.setattr(entity, "getEntities",
                        lambda *a, **k: {"c": {"username": "alice", "capabilities": ["copilot_use"]}})
    h = copilot_base.CopilotBaseHandler()
    h.getSessionKey = lambda: "sk"
    h.userName = "nobody"
    h.execute(None)
    assert seen == ["alice"]


@pytest.mark.parametrize("mod, cls", [("copilot_settings_handler", "CopilotSettingsHandler"),
                                      ("copilot_license_handler", "CopilotLicenseHandler"),
                                      ("copilot_enrich_handler", "CopilotEnrichHandler")])
def test_admin_endpoints_need_copilot_admin_to_post(mod, cls):
    import importlib
    h = getattr(importlib.import_module(mod), cls)()
    assert (h.capabilityRead, h.capabilityWrite) == ("copilot_use", "copilot_admin")


def test_every_gated_handler_inherits_base():
    """`_gate_op` / `_require_capability` live on CopilotBaseHandler. A handler
    that calls them but subclasses admin.MConfigHandler directly raises
    AttributeError on every write op (baseline `run` did, 2026-09-17)."""
    import glob
    import os
    import re
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    bad = []
    for f in glob.glob(os.path.join(root, "bin", "copilot_*_handler.py")):
        s = open(f, encoding="utf8").read()
        if re.search(r"_gate_op|_require_capability", s) and \
           re.search(r"^class \w+\(admin\.MConfigHandler\)", s, re.M):
            bad.append(os.path.basename(f))
    assert not bad, bad
