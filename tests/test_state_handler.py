# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""copilot_state: per-user KV state (the Elastic edition /api/state/{kind}/{key})."""

import json

import pytest

import copilot_state_handler as st


class FakeKV:
    def __init__(self):
        self.docs = {}

    def upsert(self, collection, key, doc):
        assert collection == st.COLLECTION
        self.docs[key] = dict(doc, _key=key)

    def get(self, collection, key):
        return self.docs.get(key)

    def delete(self, collection, key):
        self.docs.pop(key, None)

    def query(self, collection, query=None, sort=None, limit=200, skip=0, fields=None):
        return [d for d in self.docs.values()
                if all(d.get(k) == v for k, v in (query or {}).items())][:limit]


def test_put_get_roundtrip_and_user_isolation():
    kv = FakeKV()
    st.state_put(kv, "alice", "pref", "ui", json.dumps({"pageSize": 50}))
    assert st.state_get(kv, "alice", "pref", "ui") == {"pageSize": 50}
    # 同 kind/key 另一个用户看不到
    assert st.state_get(kv, "bob", "pref", "ui") is None
    # 覆盖写
    st.state_put(kv, "alice", "pref", "ui", json.dumps({"pageSize": 100}))
    assert st.state_get(kv, "alice", "pref", "ui") == {"pageSize": 100}
    assert len(kv.docs) == 1


def test_list_filters_by_user_and_kind():
    kv = FakeKV()
    st.state_put(kv, "alice", "saved", "q1", '"a"')
    st.state_put(kv, "alice", "saved", "q2", '"b"')
    st.state_put(kv, "alice", "pref", "ui", '{}')
    st.state_put(kv, "bob", "saved", "q9", '"z"')
    items = st.state_list(kv, "alice", "saved")
    assert sorted(i["key"] for i in items) == ["q1", "q2"]
    assert all(i["updated_by"] == "alice" and i["updated_at"] for i in items)


def test_delete_and_bad_value():
    kv = FakeKV()
    st.state_put(kv, "alice", "pref", "ui", '{}')
    st.state_delete(kv, "alice", "pref", "ui")
    assert st.state_get(kv, "alice", "pref", "ui") is None
    with pytest.raises(ValueError):
        st.state_put(kv, "alice", "pref", "ui", "not json")
    with pytest.raises(ValueError):
        st.state_put(kv, "alice", "pref", "ui", None)


def test_reasoning_params_reach_llm_payload():
    """provider 上的 reasoning 覆盖要真的落进 chat 请求体。"""
    import copilot_llm
    c = copilot_llm.LLMClient("https://ark.cn-beijing.volces.com/api/coding/v3", "k", "doubao-seed-2.1-turbo",
                              reasoning="off")
    assert c.reasoning_params == {"thinking": {"type": "disabled"}}
    # 默认就是 off（思考关），不传也发 disabled；auto 才是「不发参数」
    c2 = copilot_llm.LLMClient("https://ark.cn-beijing.volces.com/api/coding/v3", "k", "doubao-seed-2.1-turbo")
    assert c2.reasoning_params == {"thinking": {"type": "disabled"}}
    c3 = copilot_llm.LLMClient("https://ark.cn-beijing.volces.com/api/coding/v3", "k", "doubao-seed-2.1-turbo",
                               reasoning="auto")
    assert c3.reasoning_params == {}
    # 方舟上的 kimi 不认 thinking → 不发
    c4 = copilot_llm.LLMClient("https://ark.cn-beijing.volces.com/api/coding/v3", "k", "kimi-k2.7-code")
    assert c4.reasoning_params == {}
    # `ark-code-latest` 是编程端点的 Auto 别名，背后可能是上面任何一家：一律不发，
    # 否则落到 kimi/glm/minimax 时 400 InvalidParameter（实测）。
    for level in ("off", "low", "high", "auto"):
        c5 = copilot_llm.LLMClient("https://ark.cn-beijing.volces.com/api/coding/v3", "k",
                                   "ark-code-latest", reasoning=level)
        assert c5.reasoning_params == {}, level


# ── UI language mirrored into user-prefs ─────────────────────────────────────

def test_ui_lang_pick_is_mirrored(monkeypatch):
    seen = []
    monkeypatch.setattr(st.copilot_cmd_lang, "sync_user_prefs", lambda sk, u, lang: seen.append((sk, u, lang)))
    st.mirror_ui_lang("usk", "alice", json.dumps({"lang": "en", "pageSize": 50}))
    st.mirror_ui_lang("usk", "alice", json.dumps({"pageSize": 50}))
    st.mirror_ui_lang("usk", "alice", "[1, 2]")
    st.mirror_ui_lang("usk", "alice", "not json")
    assert seen == [("usk", "alice", "en"), ("usk", "alice", None)]


class _Args:
    def __init__(self, **kw):
        self.data = {k: [v] for k, v in kw.items()}


class _Res(dict):
    def append(self, k, v):
        self[k] = v


class _Conf(dict):
    def __missing__(self, k):
        self[k] = _Res()
        return self[k]


def _put(monkeypatch, kind, key, value, caller="alice"):
    h = st.CopilotStateHandler.__new__(st.CopilotStateHandler)
    h.callerArgs = _Args(op="put", kind=kind, key=key, value=value)
    h.userName = caller or "unknown"
    h._caller_user = caller
    h.getSessionKey = lambda: "usk"
    kv = FakeKV()
    monkeypatch.setattr(st, "KVStore", lambda sk: kv)
    conf = _Conf()
    h.handleCreate(conf)
    return conf, kv


@pytest.mark.parametrize("kind, key, mirrored", [("pref", "ui", True), ("pref", "other", False),
                                                 ("saved", "ui", False)])
def test_put_mirrors_only_the_ui_pref(monkeypatch, kind, key, mirrored):
    seen = []
    monkeypatch.setattr(st.copilot_cmd_lang, "sync_user_prefs", lambda sk, u, lang: seen.append((sk, u, lang)))
    conf, kv = _put(monkeypatch, kind, key, '{"lang": "zh"}')
    assert conf["result"]["ok"] == "true" and kv.docs
    assert seen == ([("usk", "alice", "zh")] if mirrored else [])


def test_no_caller_identity_writes_no_user_prefs(monkeypatch):
    # userName falls back to 'unknown'; that must never become a user-prefs owner.
    import splunk.rest as rest
    posts = []
    monkeypatch.setattr(rest, "simpleRequest", lambda *a, **k: posts.append((a, k)))
    conf, _kv = _put(monkeypatch, "pref", "ui", '{"lang": "en"}', caller="")
    assert conf["result"]["ok"] == "true" and posts == []


def test_user_prefs_failure_does_not_fail_the_save(monkeypatch):
    import splunk.rest as rest

    def boom(*a, **k):
        raise RuntimeError("user-prefs unreachable")
    monkeypatch.setattr(rest, "simpleRequest", boom)
    conf, kv = _put(monkeypatch, "pref", "ui", '{"lang": "en"}')
    assert conf["result"]["ok"] == "true"
    assert st.state_get(kv, "alice", "pref", "ui") == {"lang": "en"}


def test_mcp_token_kind_is_reserved():
    import copilot_mcp_tools
    from copilot_api_errors import ApiError
    kv = FakeKV()
    for fn, args in ((st.state_put, ("1",)), (st.state_delete, ())):
        with pytest.raises(ApiError) as ei:
            fn(kv, "viewer1", copilot_mcp_tools.TOKEN_KIND, "k0", *args)
        assert ei.value.code == "state_kind_reserved"
    assert kv.docs == {}
