# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Shared base for every Copilot REST handler — license gating, encrypted
storage helpers and config access on top of admin.MConfigHandler.

The actual gate / storage code lives in copilot_gate (a mixin) so the search
commands (`| copilot`, `| splexplain`) run the same checks without being an
MConfigHandler. This module keeps the public names (APP_NAME, CAP_*,
LICENSE_CRED_KEY, CopilotBaseHandler) every handler already imports.
"""
from __future__ import annotations

import splunk.admin as admin

import copilot_audit
from copilot_api_errors import recode
from copilot_gate import (  # noqa: F401 — re-exported for existing importers
    APP_NAME, CAP_ADMIN, CAP_USE, CAP_WRITE, LICENSE_CRED_KEY, _CONF_STANZAS,
    CopilotGate,
)


class CopilotBaseHandler(CopilotGate, admin.MConfigHandler):
    """Base class for every admin_external Copilot handler.

    Provides (via CopilotGate):
      * _get_config() — copilot.conf stanzas as a {stanza: {key: val}} dict
      * _get_encrypted_credential / _store_encrypted_credential — storage/passwords
      * _get_server_guid — stable per-Splunk-instance id
      * _check_license — the license gate. Call this at the top of every AI
        handleCreate; it raises admin.AdminManagerException if the license
        is missing / invalid / revoked / out of grace.
      * _gate_op / _require_capability — three-tier role gate.

    Every Copilot handler subclasses this, because it is also the endpoint
    capability gate: splunkd enforces ``capabilityRead`` (GET) and
    ``capabilityWrite`` (POST) that an MConfigHandler reports back from its
    setup call — unlike ``capability.*`` in an [admin_external] restmap stanza,
    which splunkd ignores (restmap.conf.spec; measured on 10.4: a plain `user`
    reached copilot_settings POST). Default: copilot_use for both, so a Splunk
    user without an rst_copilot_* role (and without a seat) gets 403. Admin-only
    endpoints raise WRITE_CAP / READ_CAP; mixed endpoints keep _gate_op per op.
    """

    READ_CAP = CAP_USE
    WRITE_CAP = CAP_USE

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # = setReadCapability / setWriteCapability; plain attributes so the
        # offline MConfigHandler stub in tests needs no setters.
        self.capabilityRead = self.READ_CAP
        self.capabilityWrite = self.WRITE_CAP

    def execute(self, confInfo):
        # Pooled processes: should splunkd ever reuse a handler object, the last
        # caller's capabilities must not serve this one.
        self._caps_cache = None
        copilot_audit.bind_session(self.getSessionKey())
        # Per-user data (conversations, state, favorites), rate limits and the
        # audit trail all key on userName; make it the session's user, not the
        # namespace owner, before any handleList / handleCreate runs.
        self.userName = self._caller_name()
        try:
            super().execute(confInfo)
        except Exception as e:  # noqa: BLE001 — re-raised below, recoded or as-is
            # A coded library error (CodedError) anywhere on the cause chain is
            # re-expressed as a coded body the UI translates; see recode().
            coded = recode(e)
            if coded is None:
                raise
            raise coded from e
