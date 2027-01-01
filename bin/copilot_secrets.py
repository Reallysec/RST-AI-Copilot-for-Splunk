# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Session-key-based storage/passwords helpers — the same Splunk secret store
CopilotBaseHandler._*_encrypted_credential uses, but callable from non-handler
code (the notify outbox tick + config module). Secrets never live in KV.

splunk.entity is imported lazily so importing this module offline doesn't fail;
there's no pure logic to self-check here (thin REST wrapper).
"""

from __future__ import annotations

import logging

from copilot_syskey import system_key

logger = logging.getLogger(__name__)

APP_NAME = "rst_splunk_ai_copilot"


def get_secret(session_key: str, key: str, raise_on_error: bool = False):
    from splunk import entity
    try:
        entities = entity.getEntities(
            ["storage", "passwords"], namespace=APP_NAME, owner="nobody",
            sessionKey=system_key(session_key), count=-1)
    except Exception as e:
        logger.error("storage/passwords enumerate failed: %s", e)
        if raise_on_error:
            raise
        return None
    for _, c in entities.items():
        try:
            if c["eai:acl"]["app"] == APP_NAME and c["username"] == key:
                return c["clear_password"]
        except (KeyError, TypeError):
            continue
    return None


def store_secret(session_key: str, key: str, value: str) -> bool:
    from splunk import entity
    try:
        try:
            entity.deleteEntity(["storage", "passwords"], f":{key}:",
                                namespace=APP_NAME, owner="nobody", sessionKey=system_key(session_key))
        except Exception:
            pass  # not present yet
        if not value:
            # Clearing: Splunk refuses an empty password (HTTP 400), so the
            # delete above is the whole job. Report whether it worked.
            return get_secret(session_key, key, raise_on_error=True) is None
        cred = entity.Entity(["storage", "passwords"], key,
                             contents={"password": value},
                             namespace=APP_NAME, owner="nobody")
        entity.setEntity(cred, sessionKey=system_key(session_key))
        return True
    except Exception as e:
        logger.error("store_secret('%s') failed: %s", key, e)
        return False


def delete_secret(session_key: str, key: str) -> bool:
    from splunk import entity
    try:
        entity.deleteEntity(["storage", "passwords"], f":{key}:",
                            namespace=APP_NAME, owner="nobody", sessionKey=system_key(session_key))
        return True
    except Exception as e:
        logger.error("delete_secret('%s') failed: %s", key, e)
        return False
