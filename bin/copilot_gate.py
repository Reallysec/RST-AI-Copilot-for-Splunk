# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Gate + storage primitives shared by REST handlers AND search commands.

Extracted from copilot_base so `| copilot` / `| splexplain` (splunklib
search commands, not MConfigHandlers) run the SAME license / capability /
rate-limit / credential code as the admin_external handlers. Nothing here
touches MConfigHandler; the mixin only needs `self.getSessionKey()` and
`self.userName` from whatever it is mixed into.

Mirrors the AIQA mcp_base shape because that's what mcp_license_phone_home
expects (handler._get_config / handler._get_encrypted_credential /
handler._store_encrypted_credential). Keep names byte-for-byte aligned so the
SDK doesn't need a Splunk-app-specific fork.
"""
from __future__ import annotations

import logging
import os
import sys

# bin/lib carries the vendored agentic stack (langchain, splunklib.ai).
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'lib'))

import splunk.admin as admin
import splunk.entity as entity

import copilot_audit
from copilot_api_errors import ApiError
from copilot_syskey import system_key

logger = logging.getLogger(__name__)

APP_NAME = 'rst_splunk_ai_copilot'
LICENSE_CRED_KEY = 'rst_copilot_license_key'

# license_server stanza is added in default/copilot.conf for the RST License
# Server SDK — mcp_license_phone_home._read_config() looks it up via
# _get_config()['license_server'].
_CONF_STANZAS = ('llm', 'masking', 'license_server')

# 三档角色：viewer=copilot_use，analyst=+copilot_write，
# admin=+copilot_admin；authorize.conf 里 rst_copilot_* 三个 role 依次继承。
CAP_USE = 'copilot_use'
CAP_WRITE = 'copilot_write'
CAP_ADMIN = 'copilot_admin'

# 企业版能力的 id -> 界面名。id 与许可服务器的 tier 映射一致
# ，
# 界面名只用于报错文案。不在这张表里的能力都属于开源版，无许可即可用。
# 2026-12 起只有开源版和企业版两档，专业版取消。
FEATURE_NAMES = {
    'agentic_investigation': '自主调查',
    'incident_report': '事件报告',
    'scheduled_reports': '定时报表',
    'es_incident_writeback': 'ES Incident Review 写回',
    'ticketing': '工单协作',
    'mcp_server': 'MCP 服务',
    'audit_forwarding': '审计外发',
    'llm_failover': '多提供商故障转移',
}

class CopilotGate:
    """Mixin: license gate, role gate, rate limit, copilot.conf + storage/passwords.

    Requires the host class to provide ``getSessionKey()`` and ``userName``
    (MConfigHandler has both; search commands use :class:`GateContext`).
    """

    # ------------------------------------------------------------------
    # config (copilot.conf) — used by ee/ phone_home + by app-local readers
    # ------------------------------------------------------------------
    def _get_config(self) -> dict:
        out: dict = {}
        for stanza in _CONF_STANZAS:
            try:
                ent = entity.getEntity(
                    'configs/conf-copilot', stanza,
                    namespace=APP_NAME, owner='nobody',
                    sessionKey=self.getSessionKey(),
                )
                out[stanza] = dict(ent)
            except Exception:
                out[stanza] = {}
        return out

    # ------------------------------------------------------------------
    # storage/passwords — encrypted credential helpers
    # ------------------------------------------------------------------
    def _get_encrypted_credential(self, credential_key: str, raise_on_error: bool = False):
        try:
            entities = entity.getEntities(
                ['storage', 'passwords'],
                namespace=APP_NAME, owner='nobody',
                sessionKey=system_key(self.getSessionKey()), count=-1,
            )
        except Exception as e:
            logger.error('storage/passwords enumerate failed: %s', e)
            if raise_on_error:
                raise
            return None
        for _, c in entities.items():
            try:
                if c['eai:acl']['app'] == APP_NAME and c['username'] == credential_key:
                    return c['clear_password']
            except (KeyError, TypeError):
                continue
        return None

    def _store_encrypted_credential(self, credential_key: str, credential_value: str) -> bool:
        try:
            try:
                entity.deleteEntity(
                    ['storage', 'passwords'], f':{credential_key}:',
                    namespace=APP_NAME, owner='nobody',
                    sessionKey=system_key(self.getSessionKey()),
                )
            except Exception:
                pass  # not present yet
            if not credential_value:
                # Clearing: Splunk refuses an empty password (HTTP 400), so the
                # delete above is the whole job. Report whether it worked.
                return self._get_encrypted_credential(credential_key, raise_on_error=True) is None
            cred = entity.Entity(
                ['storage', 'passwords'], credential_key,
                contents={'password': credential_value},
                namespace=APP_NAME, owner='nobody',
            )
            entity.setEntity(cred, sessionKey=system_key(self.getSessionKey()))
            return True
        except Exception as e:
            logger.error("store_encrypted_credential('%s') failed: %s", credential_key, e)
            return False

    def _delete_encrypted_credential(self, credential_key: str) -> bool:
        try:
            entity.deleteEntity(
                ['storage', 'passwords'], f':{credential_key}:',
                namespace=APP_NAME, owner='nobody',
                sessionKey=system_key(self.getSessionKey()),
            )
            return True
        except Exception as e:
            logger.error("delete_encrypted_credential('%s') failed: %s", credential_key, e)
            return False

    # ------------------------------------------------------------------
    # server identity
    # ------------------------------------------------------------------
    def _get_server_guid(self) -> str:
        try:
            info = entity.getEntity(
                '/server', 'info',
                namespace=APP_NAME, owner='nobody',
                sessionKey=self.getSessionKey(),
            )
            return info.get('guid', '') or ''
        except Exception as e:
            logger.error('cannot read /server/info: %s', e)
            return ''

    # ------------------------------------------------------------------
    # role gate — restmap capability.write is per-endpoint; mixed endpoints
    # (kb search vs upload, baseline run vs rules) gate per op here instead.
    # ------------------------------------------------------------------
    def _capabilities(self) -> set:
        cached = getattr(self, '_caps_cache', None)
        if cached is not None:
            return cached
        caps: set = set()
        self._caller_user = ''
        try:
            ents = entity.getEntities(
                ['authentication', 'current-context'],
                namespace=APP_NAME, owner='nobody',
                sessionKey=self.getSessionKey(), count=-1,
            )
            for _, c in ents.items():
                self._caller_user = c.get('username') or ''
                raw = c.get('capabilities') or []
                caps = set(raw if isinstance(raw, list) else [raw])
                roles = c.get('roles') or []
                roles = set(roles if isinstance(roles, list) else [roles])
                # Free 许可下 auth 关闭，current-context 的 capabilities 是空的但
                # roles 仍是 ['admin']；admin / sc_admin 本来就该全给。
                if roles & {'admin', 'sc_admin'}:
                    if 'admin' in roles and not raw:
                        caps.add('admin_all_objects')
                    caps |= {CAP_USE, CAP_WRITE, CAP_ADMIN}
                break
        except Exception as e:
            # fail closed: a gate that cannot see the caller's capabilities
            # must not hand out write access
            logger.warning('current-context lookup failed, denying writes: %s', e)
        self._caps_cache = caps
        return caps

    def _caller_name(self) -> str:
        """The authenticated user, from the same current-context lookup.
        MConfigHandler.userName is the URL's namespace owner instead — 'nobody'
        on every /servicesNS/nobody/... call the UI makes (measured on 10.4)."""
        self._capabilities()
        return getattr(self, '_caller_user', '') or 'unknown'

    def _require_capability(self, cap: str) -> None:
        if cap not in self._capabilities():
            raise ApiError('forbidden', capability=cap)

    def _gate_op(self, op: str, admin=(), write=()) -> None:
        if op in admin:
            self._require_capability(CAP_ADMIN)
        elif op in write:
            self._require_capability(CAP_WRITE)

    # ------------------------------------------------------------------
    # per-user rate limit — call after _check_license in AI handlers
    # ------------------------------------------------------------------
    def _enforce_rate_limit(self) -> None:
        """Token-bucket per user. Raises admin.AdminManagerException('rate_limited:
        ...') when over budget. Best-effort: a fault here never blocks a request."""
        try:
            import copilot_ratelimit
            try:
                ent = entity.getEntity('configs/conf-copilot', 'limits', namespace=APP_NAME,
                                       owner='nobody', sessionKey=self.getSessionKey())
                limits = dict(ent)
            except Exception:
                limits = {}
            rate = int(limits.get('rate_per_min', copilot_ratelimit.DEFAULT_RATE_PER_MIN)
                       or copilot_ratelimit.DEFAULT_RATE_PER_MIN)
            burst = int(limits.get('burst', copilot_ratelimit.DEFAULT_BURST)
                        or copilot_ratelimit.DEFAULT_BURST)
            user = getattr(self, 'userName', None) or 'unknown'
            allowed, retry = copilot_ratelimit.check(user, rate, burst)
            if not allowed:
                raise ApiError('rate_limited', seconds=retry, rate=rate)
        except admin.AdminManagerException:
            raise
        except Exception as e:
            logger.warning('rate limit check skipped (non-fatal): %s', e)

    # ------------------------------------------------------------------
    # license: decided in ee/licensing.py, reached through copilot_license_state
    # ------------------------------------------------------------------
    def _check_license(self) -> dict | None:
        """The verified license payload; raises ApiError without a usable one."""
        import copilot_license_state
        return copilot_license_state.check_license(self)

    def _require_feature(self, feature: str) -> dict | None:
        """Refuse with ``feature_sealed`` unless the license entitles ``feature``.
        The open-source build (no ``bin/ee/``) has no Enterprise feature."""
        import copilot_license_state
        return copilot_license_state.require_feature(self, feature)


class GateContext(CopilotGate):
    """Stand-in handler for code that runs outside admin_external (search
    commands, scripted inputs): same gate methods, session key + user injected."""

    def __init__(self, session_key: str, user: str | None = None):
        self._session_key = session_key
        copilot_audit.bind_session(session_key)
        self.userName = user or 'unknown'

    def getSessionKey(self) -> str:
        return self._session_key
