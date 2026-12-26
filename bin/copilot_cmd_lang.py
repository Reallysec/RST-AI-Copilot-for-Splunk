# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Which language `| copilot` / `| splexplain` write their errors in.

A search process never sees the browser's locale, so the commands ask, in
order, and stop at the first answer: the command's own lang= argument → the
language the user picked in the Copilot UI (KV copilot_state pref/ui, same doc
the UI reads) → Splunk user-prefs.conf [general] lang → copilot.conf
response_language → copilot.conf [reports] language (the admin's app-wide
language pick) → zh. Every lookup is best-effort: an error just falls through
to the next source, the error path must never raise its own error. A chain
where a source *failed* (e.g. KV store not up yet right after a restart) is
only reused for a few seconds, so a later error in the same search asks again.

Saving the UI pick also mirrors it into user-prefs [general] lang
(sync_user_prefs), so the next source answers while the KV store is down.
"""
from __future__ import annotations

import hashlib
import json
import logging
import time
from urllib.parse import quote

logger = logging.getLogger("copilot_cmd_lang")

APP_NAME = "rst_splunk_ai_copilot"
_KV_RETRY_DELAYS = (0.3, 0.6)  # KV 503 right after a restart: ~1 s more, then fall through
_UNSETTLED_TTL = 10.0  # s an unsettled (fallback) answer is reused within a search
_PREFS_LANG = {"zh": "zh-CN", "en": "en-US"}  # app lang -> user-prefs lang value


def _norm(value) -> str | None:
    v = str(value or "").strip().lower()
    return "en" if v.startswith("en") else "zh" if v.startswith("zh") else None


def _ui_pref(session_key: str, user: str):
    import splunk.rest as rest
    from copilot_kvstore import KVStore
    from copilot_syskey import system_key
    # Same _key as copilot_state_handler._doc_key(user, "pref", "ui"). Same
    # 404-only "absent" rule as KVStore.get, plus a short retry on 503 (KV store
    # still starting up) so the zh fallback is not cached; anything else raises
    # -> not settled.
    key = hashlib.sha1(f"{user}\x00pref\x00ui".encode("utf-8")).hexdigest()
    for delay in (*_KV_RETRY_DELAYS, None):
        try:
            _resp, content = rest.simpleRequest(
                KVStore(session_key)._url("copilot_state", "/" + key),
                sessionKey=system_key(session_key), method="GET", raiseAllErrors=True,
            )
            break
        except Exception as e:  # noqa: BLE001
            status = getattr(e, "statusCode", None)
            if status == 404:
                return None
            if status != 503 or delay is None:
                raise
            time.sleep(delay)
    doc = json.loads(content) if content else None
    return (json.loads((doc or {}).get("value") or "null") or {}).get("lang")


def _user_prefs(session_key: str, user: str):
    import splunk.rest as rest
    _resp, content = rest.simpleRequest(
        f"/servicesNS/{quote(user, safe='')}/user-prefs/data/user-prefs/general",
        sessionKey=session_key, getargs={"output_mode": "json"}, raiseAllErrors=True,
    )
    return json.loads(content)["entry"][0]["content"].get("lang")


def sync_user_prefs(session_key: str, user: str, lang) -> None:
    """Mirror the UI language pick into the user's own user-prefs [general]
    lang. Best-effort, never raises. Only that key is posted (other [general]
    keys stay as they are); a value already meaning the same language, e.g.
    en-GB, is left alone."""
    value = _PREFS_LANG.get(lang) if isinstance(lang, str) else None
    if not value or not user:
        return
    try:
        if _norm(_user_prefs(session_key, user)) == lang:
            return
    except Exception:  # noqa: BLE001 — unreadable: just write
        pass
    try:
        import splunk.rest as rest
        rest.simpleRequest(
            f"/servicesNS/{quote(user, safe='')}/user-prefs/data/user-prefs/general",
            sessionKey=session_key, method="POST", postargs={"lang": value}, raiseAllErrors=True,
        )
    except Exception as e:  # noqa: BLE001
        logger.warning("could not mirror UI language to user-prefs for %s: %s", user, e)


def _conf(session_key: str, user: str):
    import splunk.entity as entity
    return entity.getEntity("configs/conf-copilot", "llm", namespace=APP_NAME, owner="nobody",
                            sessionKey=session_key).get("response_language")  # 'auto' -> next


def _reports_conf(session_key: str, user: str):
    import splunk.entity as entity
    return entity.getEntity("configs/conf-copilot", "reports", namespace=APP_NAME, owner="nobody",
                            sessionKey=session_key).get("language")


def _resolve(session_key: str, user: str, arg: str | None) -> tuple[str, bool]:
    """(lang, settled). settled=False when a source raised before any answered:
    the result is a fallback that may change once that source is reachable."""
    lang = _norm(arg)
    if lang:
        return lang, True
    settled = True
    for source in (_ui_pref, _user_prefs, _conf, _reports_conf):
        try:
            lang = _norm(source(session_key, user))
        except Exception as e:  # noqa: BLE001 — any lookup failure falls through
            logger.debug("lang source %s failed: %s", source.__name__, e)
            settled = False
            continue
        if lang:
            return lang, settled
    return "zh", settled


def resolve(session_key: str, user: str, arg: str | None = None) -> str:
    """'en' or 'zh'."""
    return _resolve(session_key, user, arg)[0]


class ErrLangMixin:
    """For the search command classes: needs self._err, self._metadata, self.lang."""

    # Not `_lang`: splunklib keeps the lang= Option's value in self._lang.
    def _error_lang(self) -> str:
        # A settled answer is kept for the search process; an unsettled one (a
        # source failed) only briefly, so up to 20 failed splexplain rows don't
        # each repeat the whole lookup and its KV retries.
        cached = getattr(self, "_error_lang_value", None)
        if cached and (cached[1] is None or time.monotonic() < cached[1]):
            return cached[0]
        info = self._metadata.searchinfo
        lang, settled = _resolve(info.session_key, getattr(info, "username", "") or "", self.lang)
        self._error_lang_value = (lang, None if settled else time.monotonic() + _UNSETTLED_TTL)
        return lang

    def _coded(self, prefix: str, code: str, **params) -> None:
        from copilot_coded import render
        self._err("%s: %s", prefix, render(code, params, self._error_lang()))

    def _exc(self, prefix: str, e: BaseException) -> None:
        from copilot_coded import exc_message
        self._err("%s: %s", prefix, exc_message(e, self._error_lang()))
