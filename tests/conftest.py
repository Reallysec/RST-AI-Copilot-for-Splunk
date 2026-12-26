# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Pytest bootstrap.

The backend modules import Splunk's embedded Python packages (`splunk.rest`,
`splunk.admin`, `splunk.entity`) that only exist inside a running splunkd. To
unit-test the pure logic (masking, retry/backoff, circuit breaker, conversation
trimming, KB chunking) off-Splunk, we inject lightweight fakes into sys.modules
*before* the modules under test import them, and put bin/ on the path.

Tests that need Splunk I/O monkeypatch the module-level `_query` / network
helpers instead of relying on these fakes doing anything real.
"""

import os
import sys
import types

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_BIN = os.path.join(_ROOT, "bin")
if _BIN not in sys.path:
    sys.path.insert(0, _BIN)


def _install_fake_splunk():
    if "splunk" in sys.modules:
        return

    splunk = types.ModuleType("splunk")

    # --- splunk.admin ---
    admin = types.ModuleType("splunk.admin")

    class AdminManagerException(Exception):
        pass

    class ArgValidationException(Exception):
        pass

    class MConfigHandler:  # only referenced as a base class
        pass

    admin.AdminManagerException = AdminManagerException
    admin.ArgValidationException = ArgValidationException
    admin.MConfigHandler = MConfigHandler
    admin.CONTEXT_NONE = 0

    def _init(*_a, **_k):  # noqa: ANN001
        return None

    admin.init = _init

    # --- splunk.rest ---
    rest = types.ModuleType("splunk.rest")

    def _simpleRequest(*_a, **_k):  # noqa: ANN001
        raise RuntimeError("splunk.rest.simpleRequest not stubbed for this test")

    rest.simpleRequest = _simpleRequest

    # --- splunk.entity ---
    entity = types.ModuleType("splunk.entity")
    entity.getEntity = lambda *a, **k: {}
    entity.getEntities = lambda *a, **k: {}
    entity.setEntity = lambda *a, **k: None
    entity.deleteEntity = lambda *a, **k: None

    class _Entity(dict):
        def __init__(self, *_a, **k):
            super().__init__(k.get("contents") or {})

    entity.Entity = _Entity

    splunk.admin = admin
    splunk.rest = rest
    splunk.entity = entity

    sys.modules["splunk"] = splunk
    sys.modules["splunk.admin"] = admin
    sys.modules["splunk.rest"] = rest
    sys.modules["splunk.entity"] = entity


_install_fake_splunk()


import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_masking_vaults():
    """bin/tools.py activate()s a process-wide vault at import, and end_vault()
    only ends the calling thread's: clear both after every test."""
    yield
    import copilot_masking
    copilot_masking.end_vault()
    copilot_masking.deactivate()


def _ee_present() -> bool:
    import os
    return os.path.isdir(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "ee"))


def pytest_configure(config):
    config.addinivalue_line("markers", "needs_ee: runs Enterprise code from bin/ee/; skipped in the open-source tree")


def pytest_collection_modifyitems(config, items):
    if _ee_present():
        return
    skip = pytest.mark.skip(reason="Enterprise code (bin/ee/) is not in the open-source tree")
    for item in items:
        if item.get_closest_marker("needs_ee"):
            item.add_marker(skip)
