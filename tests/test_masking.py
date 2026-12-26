# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Field-masking redaction + mode resolution."""

import copilot_masking as m


class TestResolveMode:
    def test_default_is_cloud(self):
        assert m.resolve_mode(None) == "cloud"

    def test_conf_value_used(self):
        assert m.resolve_mode("private") == "private"

    def test_request_overrides_conf(self):
        # per-request override beats the instance conf
        assert m.resolve_mode("cloud", request_mode="airgapped") == "airgapped"

    def test_env_overrides_request(self, monkeypatch):
        # admin env-lock beats a per-request override
        monkeypatch.setenv("RST_MASKING_MODE", "cloud")
        assert m.resolve_mode("private", request_mode="airgapped") == "cloud"

    def test_invalid_request_mode_falls_through_to_conf(self):
        assert m.resolve_mode("private", request_mode="bogus") == "private"


class TestGetMaskingModeIsResolved:
    """copilot_config.get_masking_mode must return an ALREADY-RESOLVED mode.

    Two call sites (incident exec-summary, notify alert fan-out) passed its
    return value straight into mask_doc/mask_text. A raw '' or an unknown string
    masks nothing for ip/email/user, and the RST_MASKING_MODE admin lock was
    skipped entirely. Resolving at the source is what keeps those honest.
    """

    def _cfg(self, monkeypatch, conf_mode):
        import copilot_config as c
        monkeypatch.setattr(c.entity, "getEntity",
                            lambda *a, **k: {"mode": conf_mode}, raising=False)
        return c

    def test_blank_conf_resolves_to_cloud(self, monkeypatch):
        monkeypatch.delenv("RST_MASKING_MODE", raising=False)
        c = self._cfg(monkeypatch, "")
        assert c.get_masking_mode("SK") == "cloud"

    def test_env_lock_wins_over_conf(self, monkeypatch):
        monkeypatch.setenv("RST_MASKING_MODE", "cloud")
        c = self._cfg(monkeypatch, "airgapped")
        assert c.get_masking_mode("SK") == "cloud"

    def test_conf_value_passes_through(self, monkeypatch):
        monkeypatch.delenv("RST_MASKING_MODE", raising=False)
        c = self._cfg(monkeypatch, "private")
        assert c.get_masking_mode("SK") == "private"

    def test_unreadable_conf_still_masks(self, monkeypatch):
        monkeypatch.delenv("RST_MASKING_MODE", raising=False)
        import copilot_config as c

        def _boom(*a, **k):
            raise RuntimeError("conf unreadable")

        monkeypatch.setattr(c.entity, "getEntity", _boom, raising=False)
        assert c.get_masking_mode("SK") == "cloud"

    def test_resolved_mode_actually_masks_an_ip(self, monkeypatch):
        # the end-to-end point of the fix: mask_doc with what get_masking_mode
        # returns must redact, not pass the raw value through
        monkeypatch.delenv("RST_MASKING_MODE", raising=False)
        c = self._cfg(monkeypatch, "")
        mode = c.get_masking_mode("SK")
        assert m.mask_doc({"src_ip": "10.0.0.5"}, mode)["src_ip"] == "10.0.0.x"


class TestCreditCardAndSSN:
    def test_contiguous_card_redacted(self):
        assert "[CARD_REDACTED]" in m.mask_text("card 4111111111111111 end", "cloud")

    def test_spaced_card_redacted(self):
        assert "[CARD_REDACTED]" in m.mask_text("card 4111 1111 1111 1111 end", "cloud")

    def test_dashed_card_redacted(self):
        assert "[CARD_REDACTED]" in m.mask_text("card 4111-1111-1111-1111 end", "cloud")

    def test_amex_redacted(self):
        assert "[CARD_REDACTED]" in m.mask_text("amex 3782 822463 10005 end", "cloud")

    def test_ssn_with_dash_redacted(self):
        assert "[SSN_REDACTED]" in m.mask_text("ssn 123-45-6789 end", "cloud")

    def test_card_redacted_in_private_mode_too(self):
        assert "[CARD_REDACTED]" in m.mask_text("4111-1111-1111-1111", "private")

    def test_airgapped_leaves_card_raw(self):
        assert m.mask_text("4111-1111-1111-1111", "airgapped") == "4111-1111-1111-1111"


class TestValuePatterns:
    def test_ip_masked_cloud(self):
        assert m.mask_text("src 10.20.30.40", "cloud") == "src 10.20.30.x"

    def test_email_masked_cloud(self):
        assert m.mask_text("a@b.com", "cloud") == "***@b.com"

    def test_saas_key_redacted(self):
        out = m.mask_text("key sk-ABCDEFGHIJKLMNOPQRSTUV", "cloud")
        assert "[KEY_REDACTED]" in out

    def test_jwt_redacted(self):
        jwt = "eyJabcdefghij.eyJklmnopqrst.signaturevalue123"
        assert "[JWT_REDACTED]" in m.mask_text(jwt, "cloud")


class TestStructuredDocMasking:
    def test_field_name_secret_redacted(self):
        out = m.mask_doc({"password": "hunter2", "user": "alice"}, "cloud")
        assert out["password"] == "[REDACTED]"

    def test_ip_field_masked(self):
        out = m.mask_doc({"src_ip": "8.8.8.8"}, "cloud")
        assert out["src_ip"] == "8.8.8.x"

    def test_airgapped_doc_untouched(self):
        doc = {"password": "hunter2", "src_ip": "8.8.8.8"}
        assert m.mask_doc(doc, "airgapped") == doc

    def test_json_string_masked_structurally(self):
        out = m.mask_text('{"src_ip": "8.8.8.8"}', "cloud")
        assert "8.8.8.x" in out


class TestFailClosedOnPathologicalInput:
    """Deeply-nested input overflows the recursive walk. The handler must fail
    CLOSED (redact) — mutation testing showed nothing in the suite noticed when
    it was changed to return the raw document instead, which would hand an
    unmasked payload straight to the LLM.
    """

    def test_mask_doc_redacts_when_the_walk_overflows(self, monkeypatch):
        def _boom(_doc):
            raise RecursionError("nesting too deep")

        monkeypatch.setattr(m, "deepcopy", _boom)
        out = m.mask_doc({"src_ip": "10.0.0.5", "password": "hunter2"}, "cloud")
        assert out == "[REDACTED]", "pathological input leaked the raw document"

    def test_mask_text_falls_back_to_content_masking_on_deep_json(self):
        # A real trigger: thousands of brackets blow json.loads' recursion long
        # before any length cap. The contract is "degrade to flat content
        # masking", NOT "return the input unchanged" — content masking still runs
        # and may rewrite parts of it. What must not happen is an exception (a
        # cheap 500 for any authenticated analyst).
        payload = "[" * 4000 + "]" * 4000
        out = m.mask_text(payload, "cloud")
        assert isinstance(out, str) and out

    def test_mask_text_still_redacts_secrets_after_the_fallback(self):
        payload = "[" * 4000 + ' AKIAIOSFODNN7EXAMPLE ' + "]" * 4000
        assert "[KEY_REDACTED]" in m.mask_text(payload, "cloud")

    def test_airgapped_still_bypasses_everything(self, monkeypatch):
        monkeypatch.setattr(m, "deepcopy", lambda d: (_ for _ in ()).throw(RecursionError()))
        doc = {"src_ip": "10.0.0.5"}
        assert m.mask_doc(doc, "airgapped") == doc


def test_empty_user_field_does_not_crash():
    # Alert-feed rows carry user="" when the notable has none; cloud masking
    # used to do value[0] on it (IndexError → the whole triage batch 500s).
    for mode in ("cloud", "private", "airgapped"):
        assert m.mask_doc({"user": "", "src_ip": "10.0.0.5"}, mode)["user"] == ""
