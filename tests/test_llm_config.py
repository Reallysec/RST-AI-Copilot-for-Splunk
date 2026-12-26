# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Blank default endpoint -> the "not configured" guidance, not a crash."""
import pytest

import copilot_config
from splunk import admin


@pytest.mark.parametrize("cfg,code", [
    ({"base_url": "", "model": "", "api_key": "k"}, "llm_not_configured"),
    ({"base_url": "https://api.openai.com/v1", "model": None, "api_key": "k"}, "llm_not_configured"),
    ({"base_url": "https://api.openai.com/v1", "model": "gpt-4o-mini", "api_key": ""}, "llm_api_key_missing"),
])
def test_incomplete_config_raises_coded_guidance(cfg, code):
    # Coded ApiError so the UI renders it in the user's language (still an
    # AdminManagerException, so handlers re-raise it unchanged).
    with pytest.raises(admin.AdminManagerException) as ei:
        copilot_config.validate_llm_config(cfg)
    assert ei.value.code == code


def test_complete_config_passes():
    copilot_config.validate_llm_config(
        {"base_url": "https://api.openai.com/v1", "model": "gpt-4o-mini", "api_key": "k"})
