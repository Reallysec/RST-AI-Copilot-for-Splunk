# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""首页引导清单的事实来源（不是状态机——「折叠 / 忽略」在前端 copilot_state）。

五步各自读一个现成的信号，这里只把它们摆成一行；任何一步读不到就报 None，
前端画成「未知」而不是假绿。管理员才看得到 ①②④（配置 / 许可 / 演示数据）。
"""
from __future__ import annotations

import json
import logging

logger = logging.getLogger(__name__)


def _safe(fn, default=None):
    try:
        return fn()
    except Exception as e:  # noqa: BLE001 — a dead signal must not kill the checklist
        logger.info("onboarding signal failed: %s", e)
        return default


def llm_configured(session_key) -> bool | None:
    from copilot_config import read_settings
    return _safe(lambda: read_settings(session_key).get("api_key_configured") == "true")


def license_state(handler) -> str | None:
    """'none' | 'valid' | 'invalid' — same verifier the license page uses."""
    import copilot_license_state
    return _safe(lambda: copilot_license_state.installed_state(handler))


def whitelist_set(conf_stanza=None) -> bool | None:
    """`[limits] agentic_index_whitelist` non-empty. Reads the merged conf like
    copilot_agent does (non-secret, no session key); `conf_stanza` is for tests."""
    def _f():
        if conf_stanza is None:
            from splunk.clilib import cli_common
            st = cli_common.getConfStanza("copilot", "limits") or {}
        else:
            st = conf_stanza
        return bool(str(st.get("agentic_index_whitelist") or "").strip())
    return _safe(_f)


def demo_seeded(session_key) -> bool | None:
    import copilot_demo_seed
    return _safe(lambda: copilot_demo_seed.status(session_key)["exists"])


def asked_first_question(session_key, user) -> bool | None:
    from copilot_conversations import list_threads
    return _safe(lambda: len(list_threads(session_key, user, limit=1)) > 0)


def status(handler, session_key, user) -> dict:
    return {
        "llm_configured": llm_configured(session_key),
        "license": license_state(handler),
        "whitelist_set": whitelist_set(),
        "demo_seeded": demo_seeded(session_key),
        "asked": asked_first_question(session_key, user),
    }


def demo():
    assert whitelist_set({"agentic_index_whitelist": " rst_demo "}) is True
    assert whitelist_set({}) is False

    class Boom(dict):
        def get(self, *_a):
            raise RuntimeError("x")
    assert whitelist_set(Boom()) is None, "a failing signal reports unknown, never green"
    print(json.dumps({"ok": True}))


if __name__ == "__main__":
    demo()
