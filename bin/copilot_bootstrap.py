# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Bootstrap for the vendored agentic stack (splunklib.ai + langchain).

The agentic dependencies are NOT committed — they are platform-specific
(cp313 manylinux wheels) and installed into bin/lib/ by scripts/vendor_agentic.sh
on the target Splunk host. When present, the agentic path is used; otherwise
the app falls back to the requests-based LLM client (copilot_llm).

setup_lib_path() prepends bin/lib so vendored splunklib(>=3.0, with .ai) and
langchain shadow Splunk's built-in splunklib. agentic_available() reports
whether the agentic path can run (Python 3.13 + imports resolve)."""

import os
import sys

_BIN = os.path.dirname(__file__)
_LIB = os.path.join(_BIN, "lib")

_agentic_checked = False
_agentic_status = None  # cached dict from _compute_status()


def setup_lib_path():
    if os.path.isdir(_LIB) and _LIB not in sys.path:
        sys.path.insert(0, _LIB)


def _compute_status() -> dict:
    """Figure out whether the agentic path can run and, if not, exactly why —
    so 'tool-calling is off' is diagnosable instead of a silent fallback.

    reason ∈ {ok, python_too_old, lib_missing, splunklib_ai_missing, import_error}
    """
    py = "%d.%d.%d" % (sys.version_info[:3])
    if sys.version_info < (3, 13):
        return {"available": False, "reason": "python_too_old", "python": py,
                "detail": "agentic engine requires Splunk Python 3.13+ (Splunk 10.2+)"}
    if not os.path.isdir(_LIB):
        return {"available": False, "reason": "lib_missing", "python": py,
                "detail": "bin/lib not present — agentic stack was never vendored"}
    if not os.path.isdir(os.path.join(_LIB, "splunklib", "ai")):
        return {"available": False, "reason": "splunklib_ai_missing", "python": py,
                "detail": "bin/lib exists but splunklib.ai is absent — run vendor_agentic"}
    setup_lib_path()
    try:
        import importlib
        importlib.import_module("splunklib.ai")
        return {"available": True, "reason": "ok", "python": py, "detail": ""}
    except Exception as e:
        return {"available": False, "reason": "import_error", "python": py,
                "detail": ("%s: %s" % (type(e).__name__, e))[:300]}


def agentic_status() -> dict:
    """Cached agentic-engine status dict (see _compute_status)."""
    global _agentic_checked, _agentic_status
    if not _agentic_checked:
        _agentic_status = _compute_status()
        _agentic_checked = True
    return _agentic_status


def agentic_available() -> bool:
    """True when the vendored splunklib.ai stack can be imported. Cached."""
    return agentic_status()["available"]
