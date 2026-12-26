# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""The core's only way into the Enterprise modules in ``bin/ee/``.

Same contract as the sibling products' ``ee_loader`` (Zabbix, Elastic).
"""

from __future__ import annotations

import importlib
import importlib.util
import logging
import os
from types import ModuleType

logger = logging.getLogger(__name__)


def _find_ee() -> bool:
    # origin is None for a namespace package, i.e. a leftover directory with no
    # __init__ (an ``ee/__pycache__`` after the sources were removed).
    try:
        spec = importlib.util.find_spec("ee")
    except (ImportError, ValueError):
        return False
    if spec is None or spec.origin is None:
        return False
    # Must be this app's own bin/ee, not an unrelated package named ``ee``
    # elsewhere on Splunk's sys.path.
    own = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ee")
    return os.path.normcase(os.path.dirname(os.path.abspath(spec.origin))) == os.path.normcase(own)


# The open-source build ships without ``ee/``. Settled once per process: the
# entitlement check reads it on every request.
EE_INSTALLED = _find_ee()


def _sealed(module: str) -> bool:
    """Official packages carry most of ee/ encrypted: ``.sealed``, no ``.py``."""
    base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ee", module)
    return os.path.isfile(base + ".sealed") and not os.path.isfile(base + ".py")


def load_ee(module: str, who=None) -> ModuleType | None:
    """``ee.<module>``, or None in the open-source build.

    ``who`` (an admin handler or a session key) is needed for the modules listed in
    ``ee/sealed_ids.py``: an official package decrypts them with the license, and
    raises ApiError when it has none that covers them.

    Only the whole package may be missing. A module missing or failing to import
    inside an installed ``ee/`` is a broken build and raises."""
    if not EE_INSTALLED:
        return None
    if _sealed(module):
        return importlib.import_module("ee.sealed_features").load_module(module, who)
    return importlib.import_module(f"ee.{module}")


def try_ee(module: str, who) -> ModuleType | None:
    """``load_ee`` for callers that carry on without the module: also None when it
    is sealed and this license can't open it."""
    if not EE_INSTALLED or not _sealed(module):
        return load_ee(module, who)
    from copilot_api_errors import ApiError
    try:
        return load_ee(module, who)
    except ApiError as e:  # any license problem; an error in the module itself raises
        logger.info("ee.%s not available: %s", module, e)
        return None
