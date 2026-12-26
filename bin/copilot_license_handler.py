# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""License REST handler, exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_license.

GET (list)    : the current license status, never the raw key.
POST (create) : op=activate | deactivate | reload. activate needs accepted_terms, the
                version of LICENSE-COMMERCIAL.md the administrator agreed to.

The work is in ``bin/ee/license_handler.py``. The open-source build has no
``ee/``: GET reports the open-source edition, POST is refused.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin

import copilot_base
from copilot_api_errors import ApiError
from copilot_gate import FEATURE_NAMES
from ee_loader import load_ee


class CopilotLicenseHandler(copilot_base.CopilotBaseHandler):
    WRITE_CAP = copilot_base.CAP_ADMIN  # activate / deactivate / reload; GET stays copilot_use

    def setup(self):
        for arg in ('op', 'license_key', 'accepted_terms'):
            self.supportedArgs.addOptArg(arg)

    def handleList(self, confInfo):
        ee = load_ee('license_handler')
        out = confInfo['result']
        out.append('can_activate', 'false' if ee is None else 'true')
        if ee is not None:
            ee.status(self, confInfo)
            return
        out.append('installed', 'false')
        out.append('server_guid', self._get_server_guid())
        out.append('edition', 'community')
        out.append('entitled', json.dumps({f: False for f in FEATURE_NAMES}))

    def handleCreate(self, confInfo):
        ee = load_ee('license_handler')
        if ee is None:
            raise ApiError('license_not_in_open_source')
        ee.create(self, confInfo)


if __name__ == '__main__':
    admin.init(CopilotLicenseHandler, admin.CONTEXT_NONE)
