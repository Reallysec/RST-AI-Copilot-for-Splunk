# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Search commands speak the user's language in errors (WP3 item 4).

English for coded errors is generated from the UI's errors.ts into
bin/copilot_coded_en.py; the commands pick a language per search via
copilot_cmd_lang.resolve().
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

import copilot_cmd_lang
from copilot_api_errors import ApiError
from copilot_coded import MESSAGES, exc_message, render
from copilot_coded_en import MESSAGES_EN

_ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("gen_coded_en", _ROOT / "scripts" / "gen_coded_en.py")
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)


# ── generated English table ──────────────────────────────────────────────────

def test_generated_table_in_sync_with_errors_ts():
    want = gen.generate()
    assert gen.OUT.read_text(encoding="utf-8") == want, "run: python scripts/gen_coded_en.py"


def test_generated_table_covers_every_code():
    assert set(MESSAGES_EN) == set(MESSAGES)


def test_parse_unescapes_and_joins_literals():
    src = "export const errorEn: Record<string, string> = {\n  a: 'it\\'s',\n  // c\n  b:\n    'x ' + 'y',\n}\n"
    assert gen.parse(src) == {"a": "it's", "b": "x y"}


def test_parse_features_reads_only_the_english_block():
    src = ("x = {\n  zh: {\n    fName_a: '甲',\n  },\n"
           "  en: {\n    fName_a: 'It\\'s A',\n    fDesc_a: 'no',\n  },\n}\n")
    assert gen.parse_features(src) == {"a": "It's A"}


def test_every_gated_feature_has_an_english_name():
    from copilot_coded_en import FEATURE_NAMES_EN
    from copilot_gate import FEATURE_NAMES
    assert set(FEATURE_NAMES) <= set(FEATURE_NAMES_EN)


# ── rendering ────────────────────────────────────────────────────────────────

def test_render_both_languages():
    assert render("cmd_spl_rejected", {"reason": "r", "spl": "| delete"}) == "生成的 SPL 被只读闸拒绝（r）：| delete"
    assert render("cmd_spl_rejected", {"reason": "r", "spl": "| delete"}, "en") == \
        "The read-only guard rejected the generated SPL (r): | delete"


@pytest.mark.parametrize("code", ["feature_sealed", "engine_locked"])
def test_render_feature_name_follows_language(code):
    e = ApiError(code, feature="告警批量研判", feature_id="alert_triage")
    assert exc_message(e, "en") == MESSAGES_EN[code].format(feature="Batch triage")
    assert exc_message(e) == MESSAGES[code].format(feature="告警批量研判")


def test_render_unknown_feature_id_keeps_given_name():
    assert render("feature_sealed", {"feature": "X", "feature_id": "nope"}, "en") == \
        MESSAGES_EN["feature_sealed"].format(feature="X")


def test_render_translates_wrapped_reason_code():
    params = {"reason": MESSAGES["start_after_end"], "reason_code": "start_after_end", "reason_params": {}}
    assert render("channel_error", params, "en") == MESSAGES_EN["channel_error"].format(reason=MESSAGES_EN["start_after_end"])
    assert render("channel_error", params, "zh") == MESSAGES["channel_error"].format(reason=MESSAGES["start_after_end"])


def test_exc_message_coded_and_plain():
    e = ApiError("rate_limited", seconds=5, rate=10)
    assert exc_message(e) == e.detail
    assert exc_message(e, "en") == "Too many requests. Retry in about 5 seconds (limit 10/min per user)."
    assert exc_message(RuntimeError("boom"), "en") == "boom"


# ── language resolution ──────────────────────────────────────────────────────

def _sources(monkeypatch, ui=None, prefs=None, conf=None, calls=None, reports=None):
    def src(name, val):
        def f(sk, user):
            if calls is not None:
                calls.append(name)
            if isinstance(val, Exception):
                raise val
            return val
        f.__name__ = name
        return f
    monkeypatch.setattr(copilot_cmd_lang, "_ui_pref", src("_ui_pref", ui))
    monkeypatch.setattr(copilot_cmd_lang, "_user_prefs", src("_user_prefs", prefs))
    monkeypatch.setattr(copilot_cmd_lang, "_conf", src("_conf", conf))
    monkeypatch.setattr(copilot_cmd_lang, "_reports_conf", src("_reports_conf", reports))


@pytest.mark.parametrize("arg, ui, prefs, conf, want", [
    ("en", "zh", "zh-CN", "zh", "en"),          # argument wins
    ("EN-us", None, None, None, "en"),
    (None, "en", "zh-CN", "zh", "en"),          # then the Copilot UI pref
    (None, None, "en-US,en;q=0.9", "zh", "en"),  # then Splunk user-prefs (Accept-Language form)
    (None, None, None, "en", "en"),             # then copilot.conf response_language
    (None, None, None, "auto", "zh"),           # auto / nothing -> zh
    ("bogus", "zh", "en", "en", "zh"),          # unknown arg is ignored
])
def test_resolution_order(monkeypatch, arg, ui, prefs, conf, want):
    _sources(monkeypatch, ui, prefs, conf)
    assert copilot_cmd_lang.resolve("sk", "bob", arg) == want


def test_lookup_errors_fall_through(monkeypatch):
    calls = []
    _sources(monkeypatch, RuntimeError("kv down"), KeyError("entry"), "en", calls)
    assert copilot_cmd_lang.resolve("sk", "bob") == "en"
    assert calls == ["_ui_pref", "_user_prefs", "_conf"]


def test_reports_language_is_the_app_default(monkeypatch):
    # Nothing per-user and response_language=auto -> the admin's [reports] language.
    _sources(monkeypatch, None, None, "auto", reports="en")
    assert copilot_cmd_lang.resolve("sk", "bob") == "en"


def _clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(copilot_cmd_lang.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(copilot_cmd_lang.time, "sleep", lambda s: now.__setitem__(0, now[0] + s))
    return now


def test_failed_lookup_runs_once_for_many_failed_rows(monkeypatch):
    calls = []
    _clock(monkeypatch)
    _sources(monkeypatch, RuntimeError("kv not ready"), None, "auto", calls)
    cmd = _Cmd()
    assert [cmd._error_lang() for _ in range(20)] == ["zh"] * 20
    assert calls.count("_ui_pref") == 1


def test_failed_lookup_is_not_kept_by_a_new_search(monkeypatch):
    _clock(monkeypatch)
    _sources(monkeypatch, RuntimeError("kv not ready"), None, "auto")
    assert _Cmd()._error_lang() == "zh"
    _sources(monkeypatch, "en", None, "auto")
    assert _Cmd()._error_lang() == "en"  # a new search process asks again


class _Cmd(copilot_cmd_lang.ErrLangMixin):
    lang = None

    def __init__(self):
        from types import SimpleNamespace
        self._metadata = SimpleNamespace(searchinfo=SimpleNamespace(session_key="sk", username="bob"))


def test_failed_lookup_is_not_cached(monkeypatch):
    # Right after a restart the KV store is not up: first error falls back,
    # the next one in the same search asks again and gets the user's pick.
    calls = []
    _sources(monkeypatch, RuntimeError("kv not ready"), None, "auto", calls)
    clock = _clock(monkeypatch)
    cmd = _Cmd()
    assert cmd._error_lang() == "zh"
    _sources(monkeypatch, "en", None, "auto", calls)
    assert cmd._error_lang() == "zh"  # failed answer reused briefly (many failed rows)
    clock[0] += copilot_cmd_lang._UNSETTLED_TTL
    assert cmd._error_lang() == "en"
    assert cmd._error_lang() == "en"
    assert calls.count("_ui_pref") == 2  # only the 1st and 3rd calls looked up


def test_settled_fallback_is_cached(monkeypatch):
    calls = []
    _sources(monkeypatch, None, None, "auto", calls)
    cmd = _Cmd()
    assert cmd._error_lang() == "zh" and cmd._error_lang() == "zh"
    assert calls.count("_ui_pref") == 1


def test_stops_at_first_answer(monkeypatch):
    calls = []
    _sources(monkeypatch, "en", "zh", "zh", calls)
    assert copilot_cmd_lang.resolve("sk", "bob") == "en" and calls == ["_ui_pref"]


def test_real_sources_fail_safe_off_splunk():
    # conftest stubs raise for unstubbed REST calls: every source fails -> zh.
    assert copilot_cmd_lang.resolve("sk", "bob") == "zh"


def _kv(monkeypatch, outcome):
    import copilot_syskey
    import splunk.rest as rest
    seen = {}

    def req(url, **_k):
        seen["url"] = url
        if isinstance(outcome, Exception):
            raise outcome
        return None, outcome
    monkeypatch.setattr(rest, "simpleRequest", req)
    monkeypatch.setattr(copilot_syskey, "system_key", lambda sk: sk)
    return seen


class _RESTError(Exception):
    def __init__(self, status):
        super().__init__(f"HTTP {status}")
        self.statusCode = status


def test_ui_pref_reads_the_state_handler_doc(monkeypatch):
    from copilot_state_handler import _doc_key
    seen = _kv(monkeypatch, json.dumps({"value": '{"lang": "en", "pageSize": 50}'}))
    assert copilot_cmd_lang._ui_pref("sk", "bob") == "en"
    assert seen["url"].endswith("/storage/collections/data/copilot_state/" + _doc_key("bob", "pref", "ui"))


def test_ui_pref_missing_doc_is_an_answer(monkeypatch):
    _kv(monkeypatch, _RESTError(404))
    assert copilot_cmd_lang._ui_pref("sk", "bob") is None


def test_ui_pref_kv_not_ready_raises(monkeypatch):
    # A KV store still starting after a restart answers 503. That must not read
    # as "no pick" (KVStore.get would say absent) or the zh fallback is cached.
    _kv(monkeypatch, _RESTError(503))
    with pytest.raises(_RESTError):
        copilot_cmd_lang._ui_pref("sk", "bob")


def test_kv_not_ready_fallback_is_not_cached(monkeypatch):
    clock = _clock(monkeypatch)
    _kv(monkeypatch, _RESTError(503))
    for name in ("_user_prefs", "_conf", "_reports_conf"):
        monkeypatch.setattr(copilot_cmd_lang, name, lambda sk, user: None)
    cmd = _Cmd()
    assert cmd._error_lang() == "zh"
    _kv(monkeypatch, json.dumps({"value": '{"lang": "en"}'}))
    clock[0] += copilot_cmd_lang._UNSETTLED_TTL
    assert cmd._error_lang() == "en"


def _kv_seq(monkeypatch, answers):
    import copilot_syskey
    import splunk.rest as rest
    tries = []

    def req(url, **_k):
        tries.append(url)
        a = answers.pop(0) if len(answers) > 1 else answers[0]
        if isinstance(a, Exception):
            raise a
        return None, a
    monkeypatch.setattr(rest, "simpleRequest", req)
    monkeypatch.setattr(copilot_syskey, "system_key", lambda sk: sk)
    return tries


def test_ui_pref_retries_kv_503_briefly(monkeypatch):
    clock = _clock(monkeypatch)
    _kv_seq(monkeypatch, [_RESTError(503), _RESTError(503), json.dumps({"value": '{"lang": "en"}'})])
    assert copilot_cmd_lang._ui_pref("sk", "bob") == "en"
    assert clock[0] - 1000.0 <= 2.0


def test_ui_pref_gives_up_after_retries(monkeypatch):
    clock = _clock(monkeypatch)
    tries = _kv_seq(monkeypatch, [_RESTError(503)])
    with pytest.raises(_RESTError):
        copilot_cmd_lang._ui_pref("sk", "bob")
    assert len(tries) == 3 and clock[0] - 1000.0 <= 2.0


@pytest.mark.parametrize("status", [500, 401, None])
def test_ui_pref_does_not_retry_other_errors(monkeypatch, status):
    _clock(monkeypatch)
    tries = _kv_seq(monkeypatch, [_RESTError(status)])
    with pytest.raises(_RESTError):
        copilot_cmd_lang._ui_pref("sk", "bob")
    assert len(tries) == 1


def _prefs_rest(monkeypatch, current=None, get_error=None, post_error=None):
    import splunk.rest as rest
    posts = []

    def req(url, method="GET", postargs=None, **k):
        if method == "POST":
            posts.append((url, postargs, k.get("sessionKey")))
            if post_error:
                raise post_error
            return None, ""
        if get_error:
            raise get_error
        return None, json.dumps({"entry": [{"content": {"lang": current} if current else {}}]})
    monkeypatch.setattr(rest, "simpleRequest", req)
    return posts


@pytest.mark.parametrize("lang, want", [("zh", "zh-CN"), ("en", "en-US")])
def test_sync_user_prefs_writes_only_lang_for_the_user(monkeypatch, lang, want):
    posts = _prefs_rest(monkeypatch)
    copilot_cmd_lang.sync_user_prefs("usk", "bob smith", lang)
    assert posts == [("/servicesNS/bob%20smith/user-prefs/data/user-prefs/general", {"lang": want}, "usk")]


@pytest.mark.parametrize("lang", [None, "", "auto", "fr", "zh-CN", ["en"], {"x": 1}])
def test_sync_user_prefs_ignores_other_values(monkeypatch, lang):
    posts = _prefs_rest(monkeypatch)
    copilot_cmd_lang.sync_user_prefs("usk", "bob", lang)
    assert posts == []


def test_sync_user_prefs_keeps_a_same_language_value(monkeypatch):
    posts = _prefs_rest(monkeypatch, current="en-GB")
    copilot_cmd_lang.sync_user_prefs("usk", "bob", "en")
    assert posts == []
    copilot_cmd_lang.sync_user_prefs("usk", "bob", "zh")
    assert posts[0][1] == {"lang": "zh-CN"}


def test_sync_user_prefs_never_raises(monkeypatch):
    posts = _prefs_rest(monkeypatch, get_error=RuntimeError("down"), post_error=_RESTError(403))
    copilot_cmd_lang.sync_user_prefs("usk", "bob", "en")  # no exception
    assert len(posts) == 1


def test_mirrored_pick_answers_while_kv_is_down(monkeypatch):
    # The point of the mirror: KV 503 -> the chain's user-prefs source answers.
    _sources(monkeypatch, _RESTError(503), "en-US", None)
    assert _Cmd()._error_lang() == "en"
