# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""错误码两张表要对得上（照 Elastic 版 test_api_error_codes.py）。

中文在后端（`copilot_api_errors.MESSAGES`），英文在前端（`locales/errors.ts`）。
加了码忘了加英文，英文界面就悄悄退回中文且没有报错——这个文件就是盯着的人。
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from copilot_api_errors import MESSAGES, ApiError
import pytest  # noqa: E402

_ROOT = Path(__file__).resolve().parent.parent
_ERRORS_TS = _ROOT / "frontend" / "src" / "locales" / "errors.ts"
_PLACEHOLDER = re.compile(r"\{(\w+)\}")


def _en_table() -> dict[str, str]:
    src = _ERRORS_TS.read_text(encoding="utf-8")
    body = src.split("export const errorEn: Record<string, string> = {", 1)[1]
    body = body.split("\n}\n", 1)[0]
    return {m.group(1): m.group(2) for m in re.finditer(r"^  (\w+):\s*(.*?)(?=^  \w+:|^  //|\Z)", body, re.S | re.M)}


def test_every_code_has_an_english_message():
    missing = sorted(set(MESSAGES) - set(_en_table()))
    assert not missing, f"errors.ts 缺这些码的英文文案：{missing}"


def test_no_stale_english_messages():
    stale = sorted(set(_en_table()) - set(MESSAGES))
    assert not stale, f"errors.ts 里这些码后端已经没有了：{stale}"


def test_placeholders_match():
    en = _en_table()
    for code, zh in MESSAGES.items():
        assert set(_PLACEHOLDER.findall(en[code])) <= set(_PLACEHOLDER.findall(zh)), code


def test_host_mismatch_points_to_the_license_page():
    # The License page body explains the reissue; the coded message only points there.
    assert "「系统设置 → 产品激活」" in MESSAGES["license_host_mismatch"]
    assert "Settings → License" in _en_table()["license_host_mismatch"]


def test_notable_ids_not_es_reads_right_for_one_id():
    # "These 1 IDs …" at n = 1: the English drops the count, zh keeps it.
    en = _en_table()["notable_ids_not_es"]
    assert "{n}" not in en and "At least one ID is not an ES notable ID" in en
    assert "{n}" in MESSAGES["notable_ids_not_es"]


def test_body_shape():
    e = ApiError("feature_sealed", feature="检测规则")
    body = json.loads(str(e))
    assert body == {"detail": MESSAGES["feature_sealed"].format(feature="检测规则"),
                    "code": "feature_sealed", "params": {"feature": "检测规则"}}


def test_legacy_codes_raised_in_handlers_are_in_table():
    """老写法 AdminManagerException("xxx: …") 的码也要在表里，前端会按码查英文。"""
    codes: set[str] = set()
    for f in (_ROOT / "bin").glob("copilot_*.py"):
        codes |= set(re.findall(r"""AdminManagerException\(\s*f?['"]([a-z_]+):""", f.read_text(encoding="utf-8")))
    assert codes <= set(MESSAGES), sorted(codes - set(MESSAGES))


# ---- recode(): library CodedError -> body the UI translates ---------------
import splunk.admin as admin  # noqa: E402  (conftest stub)

from copilot_api_errors import recode  # noqa: E402
from copilot_coded import CodedError, CodedValueError  # noqa: E402


def _body(exc):
    s = str(exc)
    return json.loads(s[s.index("{"):])


def test_recode_arg_validation_keeps_class_and_gains_code():
    try:
        try:
            raise CodedValueError("start_after_end")
        except ValueError as e:
            raise admin.ArgValidationException(str(e))
    except admin.ArgValidationException as outer:
        r = recode(outer)
    assert isinstance(r, admin.ArgValidationException)
    assert _body(r)["code"] == "start_after_end"


def test_recode_internal_error_becomes_inner_code():
    try:
        try:
            raise CodedError("alert_not_found", id="a1")
        except CodedError as e:
            raise admin.AdminManagerException(f"internal_error: {e}")
    except admin.AdminManagerException as outer:
        r = recode(outer)
    assert isinstance(r, ApiError) and r.code == "alert_not_found" and r.params == {"id": "a1"}


def test_recode_outer_reason_gets_reason_code():
    try:
        try:
            raise CodedError("start_after_end")
        except CodedError as e:
            raise ApiError("channel_error", reason=str(e))
    except ApiError as outer:
        r, before = recode(outer), outer.detail
    assert r.code == "channel_error"
    assert r.params["reason_code"] == "start_after_end" and r.params["reason"] == MESSAGES["start_after_end"]
    assert r.detail == before  # zh text unchanged


def test_recode_leaves_uncoded_alone():
    assert recode(admin.ArgValidationException("plain")) is None
    assert recode(ApiError("alert_not_found", id="x")) is None


def test_recode_catch_all_yields_to_coded_cause():
    try:
        try:
            raise CodedError("alert_not_found", id="a2")
        except CodedError:
            raise ApiError("internal_error_logged")
    except ApiError as outer:
        r = recode(outer)
    assert r.code == "alert_not_found" and r.params == {"id": "a2"}


# ---- license failure reasons: known SDK texts render in zh and en ---------
from copilot_coded import _LICENSE_REASONS, license_reason_code, render  # noqa: E402
from copilot_coded_en import MESSAGES_EN  # noqa: E402

# Real texts as the SDK / gate raise them (bin/ee/rstlic_*.py).
_SDK_REASONS = {
    "License has expired": "license_reason_expired",
    "License has been revoked. Please contact support for a replacement.": "license_reason_revoked",
    "License is for server AAA, but this server is BBB": "license_reason_wrong_server",
    "Offline license is bound to a different host. This license cannot be used on this machine "
    "— request a new offline license for this host.": "license_reason_wrong_host",
    "session token is bound to a different machine (hardware fingerprint mismatch) — licenses are not portable":
        "license_reason_session_wrong_host",
    "session token was issued for a different license ('a' != 'b') — it cannot vouch for this license on this host":
        "license_reason_session_wrong_license",
    "License is for product 'x', expected 'y'": "license_reason_wrong_product",
    "License version too old. Please request a new license.": "license_reason_too_old",
    "License is too old, please request an updated license": "license_reason_too_old",
    "License issue_date is in the future": "license_reason_future_issue",
    "RSA-PSS signature verification failed": "license_reason_bad_signature",
    "Unsupported license_type. Please request an updated license.": "license_reason_unsupported_type",
    "Not an offline license. Use validate_full() / the online activation flow for this token.":
        "license_reason_not_offline",
    "no public keys configured": "license_reason_no_public_key",
    "no trusted public key; cannot verify session binding": "license_reason_no_public_key",
    "host_fingerprint is required to validate an offline license": "license_reason_no_fingerprint",
    "License verification temporarily unavailable": "license_reason_unavailable",
    "Invalid license format: expected <payload>.<signature>": "license_reason_malformed",
    "token must be 'base64.base64'": "license_reason_malformed",
    "payload is not valid JSON: x": "license_reason_malformed",
    "License missing expiry_date": "license_reason_malformed",
    "Offline license is missing its host binding (bound_fingerprint)": "license_reason_malformed",
    "unknown": "license_reason_unknown",
    "": "license_reason_unknown",
}


@pytest.mark.needs_ee
def test_license_reason_markers_exist_in_sdk():
    """A marker that no longer appears in the SDK silently stops matching."""
    src = "".join((_ROOT / "bin" / "ee" / f).read_text(encoding="utf-8")
                  for f in ("rstlic_verifier.py", "rstlic_splunk_verifier.py"))
    missing = [m for m, _ in _LICENSE_REASONS if m not in src]
    assert not missing, missing


def test_known_license_reasons_render_zh_and_en():
    en = _en_table()
    for raw, code in _SDK_REASONS.items():
        assert license_reason_code(raw) == code, raw
        e = ApiError.license_reason("license_invalid", raw)
        assert e.params["reason_code"] == code
        assert e.detail == "License 无效：" + MESSAGES[code]
        assert render(e.code, e.params, "en") == "The license is invalid: " + MESSAGES_EN[code]
        assert code in en


def test_unknown_license_reason_keeps_raw_text():
    e = ApiError.license_reason("license_activate_failed", "some brand-new SDK message")
    assert "reason_code" not in e.params
    assert e.detail == "License 激活失败：some brand-new SDK message"
    assert render(e.code, e.params, "en") == "License activation failed: some brand-new SDK message"
