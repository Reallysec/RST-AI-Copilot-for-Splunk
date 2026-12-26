# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""错误码 + 参数：让英文界面也能把后端的失败原因说清楚（照 Elastic 版 api_errors.py）。

    raise ApiError("alert_not_found", id=alert_id)

admin 框架把 AdminManagerException 的文本塞进 messages[0].text（前面还会加
"<class '…'>: "），前端 `lib/api/core.ts` 找到第一个 `{` 解析出

    {"detail": "告警不存在或已过期", "code": "alert_not_found", "params": {"id": "…"}}

中文 detail 的唯一真源是 copilot_coded.MESSAGES；前端只维护英文表
（`frontend/src/locales/errors.ts`），`tests/test_api_errors.py` 盯着两张表一致。

库层抛的 CodedError 由 recode() 在 handler 基类里统一改写，各 handler 原来怎么
包异常（str(e)、internal_error: {e}、ApiError(reason=str(e))）都不用改。

老写法 `AdminManagerException("internal_error: …")` 前端也认（按 `code: reason`
切开，reason 进 params），所以这些码也在表里，模板就是 `{reason}`。
"""
from __future__ import annotations

import json

import splunk.admin as admin

from copilot_coded import MESSAGES, CodedError, CodedValueError, license_reason_code  # noqa: F401 — re-exported


class ApiError(admin.AdminManagerException):
    """带码的 handler 错误。直接 raise，admin 框架照常 500 + messages[0].text。"""

    def __init__(self, code: str, **params):
        if code not in MESSAGES:
            raise KeyError(f"unknown api error code: {code}")
        self.code = code
        self.params = {k: v for k, v in params.items() if v is not None}
        self.detail = MESSAGES[code].format(**self.params)
        super().__init__(json.dumps(
            {"detail": self.detail, "code": code, "params": self.params}, ensure_ascii=False))

    @classmethod
    def wrapping(cls, code: str, reason_code: str, **reason_params) -> "ApiError":
        """`code`'s message with a coded {reason}: zh detail renders the reason
        text, the UI translates reason_code first. For handlers that build the
        cause themselves (no exception to chain)."""
        rp = {k: v for k, v in reason_params.items() if v is not None}
        return cls(code, reason=MESSAGES[reason_code].format(**rp), reason_code=reason_code, reason_params=rp)

    @classmethod
    def license_reason(cls, code: str, raw) -> "ApiError":
        """`code` with a license-SDK failure text as {reason}: a known text
        becomes a translated reason code, an unknown one stays raw."""
        rc = license_reason_code(raw)
        return cls.wrapping(code, rc) if rc else cls(code, reason=str(raw)[:200])


# Catch-all codes handlers raise from `except Exception:`. recode() prefers a
# coded cause found underneath them.
_GENERIC = frozenset({"internal_error_logged"})


def _nearest_coded(exc: BaseException):
    """The closest CodedError / ApiError below `exc` in its cause chain (or
    `exc` itself when it is a raw CodedError). None when there is none."""
    if isinstance(exc, CodedError):
        return exc
    seen = {id(exc)}
    cur = exc.__cause__ or exc.__context__
    while cur is not None and id(cur) not in seen:
        if isinstance(cur, (CodedError, ApiError)):
            return cur
        seen.add(id(cur))
        cur = cur.__cause__ or cur.__context__
    return None


def recode(exc: BaseException):
    """Re-express a handler exception so the UI can translate it, or None to
    leave it alone.

    Handlers wrap library errors in many ways — ArgValidationException(str(e)),
    AdminManagerException(f"internal_error: {e}"), ApiError(code, reason=str(e)).
    The coded error survives on the cause chain in every case, so:
      * outer ApiError with a {reason} slot -> keep the outer code and attach the
        inner code as reason_code / reason_params (the UI translates the reason
        first, then the outer template). zh detail is unchanged.
      * outer ArgValidationException -> same class (keeps the 400), coded body.
      * anything else (AdminManagerException, raw CodedError) -> ApiError of the
        inner code.
    """
    inner = _nearest_coded(exc)
    if inner is None:
        return None
    if isinstance(exc, ApiError):
        if exc.code in _GENERIC:
            # a handler's catch-all; a coded cause underneath says more
            return ApiError(inner.code, **inner.params)
        if "reason" not in exc.params:
            return None  # the outer code is already the specific one
        return ApiError(exc.code, **exc.params, reason_code=inner.code, reason_params=inner.params)
    if isinstance(exc, admin.ArgValidationException):
        return admin.ArgValidationException(json.dumps(
            {"detail": inner.detail, "code": inner.code, "params": inner.params}, ensure_ascii=False))
    return ApiError(inner.code, **inner.params)


def demo() -> None:
    e = ApiError("alert_not_found", id="x")
    body = json.loads(str(e))
    assert body["code"] == "alert_not_found" and body["params"] == {"id": "x"}
    assert isinstance(e, admin.AdminManagerException)
    try:
        ApiError("no_such_code")
    except KeyError:
        pass
    else:
        raise AssertionError("unknown code must be loud")
    print("copilot_api_errors demo ok")


if __name__ == "__main__":
    demo()
