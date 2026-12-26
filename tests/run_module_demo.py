# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Child-process launcher for a module's ``demo()`` self-check.

Importing ``conftest`` installs the fake ``splunk.*`` shim (and puts ``bin/`` on
the path) so modules that hard-import ``splunk.rest`` at top level load
off-Splunk, then we run the module's ``__main__`` block via runpy. Invoked by
``test_module_demos.py`` as ``python run_module_demo.py <modpath> [--selfcheck]``.
"""

import os
import runpy
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import conftest  # noqa: F401  -- side effect: installs fake splunk, adds bin/ to path

mod_path = sys.argv[1]
sys.argv = [mod_path, *sys.argv[2:]]  # forward --selfcheck to the module
runpy.run_path(mod_path, run_name="__main__")
