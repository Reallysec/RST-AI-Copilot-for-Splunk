# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Run copilot_llm_reasoning's self-check (family detection, per-family params,
Anthropic thinking budget kept below max_tokens) under pytest."""

import copilot_llm_reasoning


def test_reasoning_demo():
    copilot_llm_reasoning.demo()
