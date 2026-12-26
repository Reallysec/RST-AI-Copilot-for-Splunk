# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Response-language resolution + directive (#9 i18n)."""

import copilot_prompts as p


class TestResolveLanguage:
    def test_conf_pin_zh(self):
        assert p.resolve_language("zh", "en-US") == "zh"

    def test_conf_pin_en(self):
        assert p.resolve_language("en", "zh-CN") == "en"

    def test_auto_follows_en_locale(self):
        assert p.resolve_language("auto", "en-US") == "en"
        assert p.resolve_language("", "en-GB") == "en"

    def test_auto_follows_zh_locale(self):
        assert p.resolve_language("auto", "zh-CN") == "zh"

    def test_auto_default_is_zh(self):
        assert p.resolve_language("auto", None) == "zh"
        assert p.resolve_language(None, "") == "zh"


class TestWithLanguage:
    def test_en_appends_directive(self):
        out = p.with_language("BASE PROMPT", "en")
        assert out.startswith("BASE PROMPT")
        assert "ENGLISH" in out and len(out) > len("BASE PROMPT")

    def test_zh_is_noop(self):
        assert p.with_language("BASE PROMPT", "zh") == "BASE PROMPT"
