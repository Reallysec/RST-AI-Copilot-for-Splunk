# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Run every module's offline ``demo()`` self-check as a subprocess.

The house rule is that each non-trivial ``bin/*.py`` keeps a splunk-free
``demo()`` with ``assert``s, invoked from ``if __name__ == "__main__"``, so a
bare ``python mod.py`` is a runnable smoke test. Nothing enforced that
collectively -- this test does: it discovers every such module and asserts the
self-check exits 0. New modules with a ``demo()`` are picked up automatically.

Subprocess (not import) isolation is deliberate: a demo may print, set env, or
touch sys.modules, and running the real ``__main__`` block is exactly the
manual check a dev already does. The child goes through ``run_module_demo.py``,
which installs conftest's fake ``splunk.*`` shim first so modules that
hard-import ``splunk.rest`` at top level still load off-Splunk.
"""

import os
import subprocess
import sys

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_BIN = os.path.join(_ROOT, "bin")
_RUNNER = os.path.join(_HERE, "run_module_demo.py")


def _demo_modules():
    mods = []
    for name in sorted(os.listdir(_BIN)):
        if not name.endswith(".py"):
            continue
        path = os.path.join(_BIN, name)
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        if "def demo(" not in src or "__main__" not in src:
            continue
        # copilot_tick / eol_sync gate demo behind --selfcheck; a bare run does
        # real work (a tick / a network sync), so pass the flag when present.
        flag = ["--selfcheck"] if "--selfcheck" in src else []
        mods.append((name, path, flag))
    return mods


_MODULES = _demo_modules()


def test_demo_modules_discovered():
    # Guard against the discovery glob silently matching nothing (e.g. a moved
    # bin dir) -- that would make every parametrized case vanish and look green.
    assert len(_MODULES) >= 20, f"only found {len(_MODULES)} demo modules"


@pytest.mark.parametrize("name,path,flag", _MODULES, ids=[m[0] for m in _MODULES])
def test_module_demo(name, path, flag):
    proc = subprocess.run(
        [sys.executable, _RUNNER, path, *flag],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=_ROOT,
    )
    assert proc.returncode == 0, (
        f"{name} self-check failed (rc={proc.returncode})\n"
        f"--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}"
    )
