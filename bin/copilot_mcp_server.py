#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Launcher for the MCP server (inputs.conf `script://./bin/copilot_mcp_server.py`).

The server itself is Enterprise (ee/mcp_server.py). In the open-source build
there is no ee/ and this script exits at once, like `[mcp] enabled=0`, so the
input can stay registered.

An official package has the server sealed. Without a license this script exits
too; Splunk runs it again every minute (interval = 60, never twice at a time) with
a fresh session key, so the server starts once a license is activated.
"""
from __future__ import annotations

import logging
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "lib"))

import ee_loader  # noqa: E402

logger = logging.getLogger("copilot_mcp")
DEFAULTS = {"enabled": "0", "bind": "127.0.0.1", "port": "18100"}


def conf() -> dict:
    try:
        from splunk.clilib import cli_common
        return {**DEFAULTS, **(cli_common.getConfStanza("copilot", "mcp") or {})}
    except Exception:  # noqa: BLE001 — outside splunk (tests / dry run)
        return dict(DEFAULTS)


def _truthy(v) -> bool:
    return str(v or "").strip().lower() in ("1", "true", "yes", "on")


def _session_key(c: dict) -> str:
    """passAuth stdin key, else `[mcp] splunk_token` from storage/passwords."""
    key = ""
    try:
        if not sys.stdin.isatty():
            key = sys.stdin.readline().strip()
    except Exception:  # noqa: BLE001
        key = ""
    if key:
        return key
    return str(c.get("splunk_token") or "").strip()


def main() -> int:
    if not ee_loader.EE_INSTALLED:
        return 0  # quiet: stderr lands in splunkd.log as an ERROR line
    # stderr lands in splunkd.log as ERROR ExecProcessor lines: keep the
    # libraries at WARNING and only our own start/stop lines at INFO.
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr,
                        format="%(asctime)s %(levelname)s copilot_mcp %(message)s")
    logger.setLevel(logging.INFO)
    c = conf()
    if not _truthy(c.get("enabled")):
        return 0
    key = _session_key(c)
    if not key:
        logger.error("no session key (passAuth) and no [mcp] splunk_token — cannot start")
        return 2
    # mcp_tools first: mcp_server imports it.
    if ee_loader.try_ee("mcp_tools", key) is None:
        return 0
    server = ee_loader.try_ee("mcp_server", key)
    return 0 if server is None else server.main(c, key)


if __name__ == "__main__":
    sys.exit(main())
