# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""The Enterprise gate as the core sees it: which features are gated, where the
handlers ask, and what the open-source build answers. What a license entitles is
tested in tests/ee/test_license_gate.py.
"""
import pytest

import copilot_gate
from copilot_api_errors import ApiError
from ee_stub import set_entitled


def _code(e):
    import json
    return json.loads(str(e))["code"]


def test_every_paid_feature_is_enterprise():
    assert {"agentic_investigation", "incident_report", "scheduled_reports"} <= set(copilot_gate.FEATURE_NAMES)
    for free in ("alert_triage", "alert_investigation", "detection_rule_copilot",
                 "platform_ops_copilot", "alert_noise_reduction", "reports"):
        assert free not in copilot_gate.FEATURE_NAMES, free


def test_every_gated_feature_id_has_a_display_name():
    """A typo'd id would otherwise surface to the operator as a bare string."""
    import pathlib
    import re
    bin_dir = pathlib.Path(__file__).resolve().parent.parent / "bin"
    used = set()
    for path in bin_dir.glob("copilot_*.py"):
        used |= set(re.findall(r"_require_feature\(['\"]([a-z_]+)['\"]\)",
                               path.read_text(encoding="utf-8")))
    assert used, "no _require_feature call sites found — did the gate move?"
    assert used <= set(copilot_gate.FEATURE_NAMES), used - set(copilot_gate.FEATURE_NAMES)


def test_free_capabilities_never_touch_the_license():
    """Community runs these with no license: their handlers must not call the
    license gate at all (a removed call creeping back would lock them again)."""
    import pathlib
    bin_dir = pathlib.Path(__file__).resolve().parent.parent / "bin"
    for name in ("copilot_nl2spl_handler.py", "copilot_explain_handler.py",
                 "copilot_kb_handler.py", "copilot_preview_handler.py",
                 "copilot_onboard_handler.py", "copilot_cmd.py", "copilot_splexplain_cmd.py"):
        text = (bin_dir / name).read_text(encoding="utf-8")
        assert "_check_license(" not in text, name
        assert "solutions_library" not in text, name


# --- 2026-12 Enterprise entry points -----------------------------------------

def test_scheduled_report_generation_needs_scheduled_reports(monkeypatch):
    """The scheduler entry (ee/report_scheduler.tick_generate) asks for the
    Enterprise id before generating anything; manual reports stay in the core."""
    import copilot_tick
    rs = pytest.importorskip("ee.report_scheduler")
    assert ("reports", "ee.report_scheduler:tick_generate") in copilot_tick.TICK_JOBS
    assert ("report_push", "ee.report_scheduler:tick_push") in copilot_tick.TICK_JOBS
    asked, ran = [], []
    monkeypatch.setattr(rs, "generate_due", lambda kv, sk: ran.append(sk) or ["daily"])
    set_entitled(monkeypatch, lambda sk, f: asked.append(f) or False)
    assert rs.tick_generate(object(), "SK") == [] and ran == []
    set_entitled(monkeypatch, lambda sk, f: asked.append(f) or True)
    assert rs.tick_generate(object(), "SK") == ["daily"] and ran == ["SK"]
    assert set(asked) == {"scheduled_reports"}


def _sealing_handler(cls, args, monkeypatch):
    h = object.__new__(cls)
    h.userName = "alice"
    h.callerArgs = type("A", (), {"data": {k: [v] for k, v in args.items()}})()
    asked = []

    def require(self, feature):
        asked.append(feature)
        raise ApiError("feature_sealed", feature=feature, feature_id=feature)
    monkeypatch.setattr(cls, "_require_feature", require, raising=False)
    for name in ("_require_capability", "_gate_op"):
        monkeypatch.setattr(cls, name, lambda self, *a, **k: None, raising=False)
    monkeypatch.setattr(cls, "getSessionKey", lambda self: "sk", raising=False)
    return h, asked


def test_incident_report_is_enterprise(monkeypatch):
    import copilot_incident_handler as IH
    h, asked = _sealing_handler(IH.CopilotIncidentHandler, {"investigation": "{}"}, monkeypatch)
    with pytest.raises(Exception) as ei:
        h.handleCreate({"result": None})
    assert asked == ["incident_report"] and "feature_sealed" in str(ei.value)


@pytest.mark.parametrize("stored, periods, sealed", [
    ([], ["daily"], True),             # adding a period
    (["daily"], ["daily", "weekly"], True),
    ([], [], False),                   # threshold only
    (["daily"], ["daily"], False),     # form resubmits what is stored
    (["daily", "weekly"], ["daily"], False),  # removing one
])
def test_saving_report_periods_is_enterprise(monkeypatch, stored, periods, sealed):
    """The schedule form also carries the (free) alert-push threshold and
    resubmits the stored periods: only adding a period needs scheduled_reports."""
    import json
    import copilot_notify
    import copilot_notify_handler as NH
    monkeypatch.setattr(NH, "KVStore", lambda sk: None)
    monkeypatch.setattr(copilot_notify, "save_schedule", lambda kv, s: {"schedule": s})
    monkeypatch.setattr(copilot_notify, "get_config", lambda kv, **k: {"schedule": {"periods": stored}})
    h, asked = _sealing_handler(NH.CopilotNotifyHandler,
                                {"op": "save_schedule", "schedule": json.dumps({"periods": periods})},
                                monkeypatch)

    class Res(dict):
        def append(self, k, v):
            self[k] = v
    if sealed:
        with pytest.raises(Exception) as ei:
            h.handleCreate({"result": Res()})
        assert asked == ["scheduled_reports"] and "feature_sealed" in str(ei.value)
    else:
        h.handleCreate({"result": Res()})
        assert asked == []


# --- open-source build: no bin/ee/ -------------------------------------------

def test_without_ee_every_enterprise_feature_is_off(monkeypatch):
    """Same contract as the sibling products: the open-source build has no
    Enterprise feature, whatever the license says, and loads nothing from ee/."""
    import ee_loader
    monkeypatch.setattr(ee_loader, "EE_INSTALLED", False)
    assert ee_loader.load_ee("incident_report") is None
    g = copilot_gate.GateContext("sk")
    for feature in copilot_gate.FEATURE_NAMES:
        with pytest.raises(ApiError) as ei:
            g._require_feature(feature)
        assert _code(ei.value) == "feature_sealed"


def test_ee_loader_ignores_a_foreign_ee_package(monkeypatch, tmp_path):
    """An unrelated package named ``ee`` elsewhere on sys.path is not ours."""
    import importlib.util
    import ee_loader
    pkg = tmp_path / "ee"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    spec = importlib.util.spec_from_file_location("ee", pkg / "__init__.py")
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: spec)
    assert ee_loader._find_ee() is False


def test_tick_skips_ee_jobs_in_the_open_source_build(monkeypatch):
    """Without bin/ee/ the scheduled-report jobs are skipped, not errors."""
    import copilot_tick
    import ee_loader
    monkeypatch.setattr(ee_loader, "EE_INSTALLED", False)
    for name, target in copilot_tick.TICK_JOBS:
        if target.startswith("ee."):
            assert copilot_tick._run_job(name, target, object(), "SK") is None


def test_mcp_launcher_exits_quietly_without_ee(monkeypatch, capsys):
    """The inputs.conf script stays registered in the open-source build: without
    bin/ee/ it returns 0 at once and writes nothing to splunkd.log."""
    import copilot_mcp_server
    import ee_loader
    monkeypatch.setattr(ee_loader, "EE_INSTALLED", False)
    assert copilot_mcp_server.main() == 0
    assert capsys.readouterr().err == ""


def test_mcp_launcher_starts_only_with_a_license(monkeypatch, capsys):
    """Without one it exits quietly; Splunk runs it again a minute later."""
    import configparser
    import os
    import types
    import copilot_mcp_server as m
    import ee_loader
    monkeypatch.setattr(ee_loader, "EE_INSTALLED", True)
    monkeypatch.setattr(m, "conf", lambda: {"enabled": "1"})
    monkeypatch.setattr(m, "_session_key", lambda c: "sk")
    monkeypatch.setattr(ee_loader, "try_ee", lambda mod, who: None)
    assert m.main() == 0 and capsys.readouterr().err == ""
    server = types.SimpleNamespace(main=lambda c, key: (c["enabled"], key))
    monkeypatch.setattr(ee_loader, "try_ee", lambda mod, who: server)
    assert m.main() == ("1", "sk")
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.read(os.path.join(m.HERE, "..", "default", "inputs.conf"), encoding="utf-8")
    assert int(cp["script://./bin/copilot_mcp_server.py"]["interval"]) > 0


def test_license_page_without_ee_reports_the_open_source_edition(monkeypatch):
    """GET answers without a license module, POST refuses to activate."""
    import json
    import copilot_license_handler as LH
    import copilot_license_state
    import ee_loader
    monkeypatch.setattr(ee_loader, "EE_INSTALLED", False)

    class Res(dict):
        def append(self, k, v):
            self[k] = v
    h = LH.CopilotLicenseHandler.__new__(LH.CopilotLicenseHandler)
    h._get_server_guid = lambda: "GUID"
    out = Res()
    h.handleList({"result": out})
    assert out["installed"] == "false" and out["edition"] == "community" and out["can_activate"] == "false"
    assert set(json.loads(out["entitled"])) == set(copilot_gate.FEATURE_NAMES)
    assert not any(json.loads(out["entitled"]).values())
    with pytest.raises(ApiError) as ei:
        h.handleCreate({"result": Res()})
    assert _code(ei.value) == "license_not_in_open_source"
    assert copilot_license_state.installed_state(h) == "none"
    with pytest.raises(ApiError) as ei:
        h._check_license()
    assert _code(ei.value) == "license_required"


def test_the_core_imports_no_license_module():
    """The core reaches ee/ through ee_loader only."""
    import pathlib
    import re
    bin_dir = pathlib.Path(__file__).resolve().parent.parent / "bin"
    for path in bin_dir.glob("*.py"):
        hits = re.findall(r"(?m)^\s*(?:from|import) (?:ee\b(?!_)|rstlic_\w+|license_verifier|mcp_license_phone_home).*",
                          path.read_text(encoding="utf-8"))
        assert not hits, (path.name, hits)
