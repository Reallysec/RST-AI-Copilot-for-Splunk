# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Agentic wall-clock timeout plumbing (no splunklib needed — tests _run_async)."""

import asyncio

import pytest

import copilot_agent


def test_run_async_returns_value():
    async def quick():
        return 42
    assert copilot_agent._run_async(quick(), timeout=5) == 42


def test_run_async_no_timeout_still_runs():
    async def quick():
        return "ok"
    assert copilot_agent._run_async(quick()) == "ok"


def test_run_async_times_out():
    async def slow():
        await asyncio.sleep(2)
        return "should not reach"
    with pytest.raises((asyncio.TimeoutError, TimeoutError)):
        copilot_agent._run_async(slow(), timeout=0.05)


def test_default_timeout_is_finite():
    assert isinstance(copilot_agent.AGENTIC_DEFAULT_TIMEOUT, int)
    assert 0 < copilot_agent.AGENTIC_DEFAULT_TIMEOUT <= 600
