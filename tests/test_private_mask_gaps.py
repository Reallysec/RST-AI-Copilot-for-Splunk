# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""2.0.17-rc3 leaks found by wp-run:

1. private mode left IPs in free text and in fields the name rules don't know
   (`dest`, `url`, `_raw`) unmasked unless they were already in the vault;
2. `user=j.chen` / `src_user="..."` / `account=` inside free text was not
   masked in either mode.
Both now mask by content with reversible placeholders, and the agent's run_spl
still restores them (guard re-run, unresolved placeholders refused).
"""
from __future__ import annotations

import importlib
import json
import os
import sys
import types

import pytest

import copilot_masking as m


@pytest.fixture
def private():
    v = m.begin_vault("private")
    yield v
    m.end_vault()


# ------------------------------------------------- 1. private-mode IPs
def test_private_dest_field_ip_is_masked(private):
    out = m.mask_doc({"dest": "10.20.30.40"}, "private")
    assert out == {"dest": "10.20.x.x#1"}
    assert private.unmask_text(out["dest"]) == "10.20.30.40"


def test_private_url_ip_is_masked(private):
    out = m.mask_doc({"url": "http://10.20.30.40:8080/admin"}, "private")
    assert out == {"url": "http://10.20.x.x#1:8080/admin"}


def test_private_raw_ip_is_masked(private):
    out = m.mask_doc({"_raw": "Failed password from 10.20.30.40 port 22"}, "private")
    assert "10.20.30.40" not in json.dumps(out) and "10.20.x.x#1" in out["_raw"]


def test_private_free_text_ip_is_masked(private):
    out = m.mask_text("beacon 10.20.30.40 -> 10.20.30.41, v6 2001:db8:1:2::5", "private")
    assert out == "beacon 10.20.x.x#1 -> 10.20.x.x#2, v6 2001:db8:1::x#1"


def test_private_without_vault_keeps_the_lossy_shape():
    assert m.mask_text("from 10.20.30.40", "private") == "from 10.20.x.x"


def test_airgapped_still_masks_nothing():
    text = "from 10.20.30.40 user=j.chen"
    assert m.mask_text(text, "airgapped") == text
    assert m.mask_doc({"dest": "10.20.30.40"}, "airgapped") == {"dest": "10.20.30.40"}


# ---------------------------------------------- 2. user=... in free text
@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text", [
    "login ok user=j.chen from host1",
    'login ok user="j.chen" from host1',
    "login ok username=j.chen",
    "login ok src_user=j.chen",
    "login ok account=j.chen",
    "login ok Account_Name='j.chen'",
])
def test_free_text_user_pairs_are_masked(mode, text):
    v = m.begin_vault(mode)
    try:
        out = m.mask_text(text + " (again: j.chen)", mode)
    finally:
        m.end_vault()
    assert "j.chen" not in out, out
    assert v.unmask_text(out) == text + " (again: j.chen)"


def test_free_text_user_pair_in_a_raw_field(private):
    out = m.mask_doc({"_raw": "sshd: Accepted user=j.chen", "dest": "web01"}, "private")
    assert out["_raw"] == "sshd: Accepted user=j.***n#1" and out["dest"] == "web01"


@pytest.mark.parametrize("text", [
    "user=a*",               # a wildcard
    "user=$user$",           # a dashboard token
    "user=j***n#1",          # already a placeholder
    "user_agent=Mozilla",    # not a user field
    "user=",                 # nothing to mask
])
def test_free_text_pairs_that_are_not_usernames_stay(text):
    m.begin_vault("cloud")
    try:
        assert m.mask_text(text, "cloud") == text
    finally:
        m.end_vault()


def test_user_pair_in_saved_spl_is_masked_once(private):
    out = m.mask_spl('search index=a user="j.chen" src=10.20.30.40', "private")
    assert out == 'search index=a user="j.***n#1" src=10.20.x.x#1'


# ------------------------------------- 3. run_spl round trip (private)
@pytest.fixture
def tools_private(monkeypatch):
    pytest.importorskip("cryptography")
    reg = types.ModuleType("splunklib.ai.registry")

    class ToolRegistry:
        def tool(self, *a, **k):
            return lambda fn: fn

    reg.ToolContext, reg.ToolRegistry = object, ToolRegistry
    ai = types.ModuleType("splunklib.ai")
    ai.registry = reg
    pkg = types.ModuleType("splunklib")
    pkg.ai = ai
    for name, mod in (("splunklib", pkg), ("splunklib.ai", ai), ("splunklib.ai.registry", reg),
                      ("splunklib.results", types.ModuleType("splunklib.results"))):
        monkeypatch.setitem(sys.modules, name, mod)
    parent = m.Vault()
    path, key = parent.share()
    for k, v in {"RST_COPILOT_TOOL_MASK": "private", "RST_COPILOT_TOOL_VAULT": path,
                 "RST_COPILOT_TOOL_VAULT_KEY": key, "RST_COPILOT_TOOL_MAX": "0",
                 "RST_COPILOT_TOOL_TRACE": "", "RST_COPILOT_TOOL_INDEXES": ""}.items():
        monkeypatch.setenv(k, v)
    sys.modules.pop("tools", None)
    tools = importlib.import_module("tools")
    executed, traced = [], []
    tools._trace = lambda tool, ok, **extra: traced.append((tool, ok, extra))
    yield tools, executed, traced
    sys.modules.pop("tools", None)
    m.end_vault()
    os.remove(path)


def _ctx():
    return type("C", (), {"service": None})()


def test_private_rows_mask_dest_url_raw_and_restore_in_the_next_search(tools_private):
    tools, executed, traced = tools_private
    tools._rows = lambda ctx, spl, count: executed.append(spl) or [
        {"dest": "10.20.30.40", "url": "http://10.20.30.41/x", "_raw": "conn 10.20.30.40 user=j.chen"}]
    first = json.loads(tools.run_spl(_ctx(), "search index=fw"))
    row = first["rows"][0]
    assert row == {"dest": "10.20.x.x#1", "url": "http://10.20.x.x#2/x", "_raw": "conn 10.20.x.x#1 user=j.***n#1"}
    tools.run_spl(_ctx(), "search index=fw dest=10.20.x.x#1 user=j.***n#1")
    assert executed[-1] == 'search index=fw dest="10.20.30.40" user="j.chen"'


def test_private_ambiguous_bare_shape_is_refused(tools_private):
    tools, executed, traced = tools_private
    tools._rows = lambda ctx, spl, count: executed.append(spl) or [{"dest": "10.20.30.40"}, {"dest": "10.20.9.9"}]
    tools.run_spl(_ctx(), "search index=fw")
    out = json.loads(tools.run_spl(_ctx(), "search index=fw dest=10.20.x.x"))
    assert out["error"].startswith("refused") and len(executed) == 1


def test_private_restored_value_is_guard_checked(tools_private):
    tools, executed, traced = tools_private
    tools._rows = lambda ctx, spl, count: executed.append(spl) or [{"_raw": 'user="x | delete"'}]
    out = json.loads(tools.run_spl(_ctx(), "search index=a"))
    tok = out["rows"][0]["_raw"].split('"')[1]
    assert "delete" not in tok
    out = json.loads(tools.run_spl(_ctx(), f'search index=a user="{tok}"'))
    assert out["error"].startswith("refused") and len(executed) == 1


@pytest.mark.parametrize("mode", ["cloud", "private"])
def test_a_username_with_a_space_still_round_trips(mode):
    """`j chen` used to mint `j ***n#1` (private), which nothing recognised as a
    placeholder: it could never be restored and ran as a wildcard."""
    v = m.begin_vault(mode)
    try:
        tok = m.mask_doc({"user": "j chen"}, mode)["user"]
        assert m.strip_tokens(tok) != tok          # recognised as a placeholder
        assert v.unmask_spl(f'search user="{tok}"') == 'search user="j chen"'
    finally:
        m.end_vault()


# ------------------------------------------ 4. secret pairs in free text
@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, expect", [
    ("login password=hunter2 ok", "login password=[REDACTED]"),          # fail closed: the tail goes too
    ('login password="hunter 2" ok', 'login password="[REDACTED]" ok'),
    ("login passwd='hunter2' ok", "login passwd='[REDACTED]' ok"),
    ("mysql -u root pwd=abc ok", "mysql -u root pwd=[REDACTED]"),
    ("GET /cb?token=abc123&x=1", "GET /cb?token=[REDACTED]&x=1"),
    ("api_key=abc apikey=def", "api_key=[REDACTED] apikey=[REDACTED]"),
    ("secret: s3cr3t", "secret: [REDACTED]"),
    ('{"password": "hunter2", broken', '{"password": "[REDACTED]", broken'),
    ("X-Api-Key: abc", "X-Api-Key: [REDACTED]"),
    ("Authorization: Basic dXM=", "Authorization: Basic [REDACTED]"),
    ("Authorization: Bearer abc", "Authorization: Bearer [REDACTED]"),
    ("Authorization: abcdef", "Authorization: [REDACTED]"),
    ("db_password=x", "db_password=[REDACTED]"),
])
def test_free_text_secret_pairs_are_redacted(mode, text, expect):
    v = m.begin_vault(mode)
    try:
        assert m.mask_text(text, mode) == expect
        assert len(v) == 0  # redacted, never put in the vault
    finally:
        m.end_vault()


def test_long_bearer_still_goes_through_the_header_pattern():
    assert m.mask_text("Authorization: Bearer abcdefghijkl", "cloud") == "Authorization: [AUTH_REDACTED]"


@pytest.mark.parametrize("text", [
    "password_policy=strict token_type=bearer pwdLastSet=13300000",
    "the password was changed",
    "passwordless=true tokens=5",
])
def test_secret_lookalike_keys_are_left_alone(text):
    assert m.mask_text(text, "cloud") == text


def test_secret_pairs_are_not_redacted_in_airgapped():
    assert m.mask_text("password=hunter2", "airgapped") == "password=hunter2"


def test_secret_pair_in_a_raw_field(private):
    out = m.mask_doc({"_raw": "auth ok password=hunter2 user=j.chen"}, "private")
    assert out["_raw"] == "auth ok password=[REDACTED] user=j.***n#1"


# --------------------------------- 5. Bearer/Basic without over-masking
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqY2hlbiJ9.c2lnbmF0dXJlLXNpZw"


@pytest.mark.parametrize("text, expect", [
    (f"Authorization: Bearer {JWT}", "Authorization: Bearer [JWT_REDACTED]"),   # JWT pass first
    (f'curl -H "Authorization: Bearer {JWT}" x', 'curl -H "Authorization: Bearer [JWT_REDACTED]" x'),
    ('curl -H "Authorization: Bearer opaque-access-tok" x', 'curl -H "Authorization: [AUTH_REDACTED]" x'),
    ("authorization=Basic dXNlcjpwYXNz", "authorization=[AUTH_REDACTED]"),
    ("Proxy-Authorization: Basic dXNlcjpwYXNz", "Proxy-Authorization: [AUTH_REDACTED]"),
    ("sent bearer abcd1234efgh5678ijkl ok", "sent [AUTH_REDACTED] ok"),       # token-ish, no header
    ("Authorization: Basic dXNlcjpwYXNz user=bob", "Authorization: [AUTH_REDACTED] user=b***b"),   # next key kept
])
def test_real_auth_credentials_are_still_redacted(text, expect):
    assert m.mask_text(text, "cloud") == expect


@pytest.mark.parametrize("text", [
    "token_type=bearer pwdLastSet=13300000",      # used to swallow pwdLastSet=
    "token_type=Bearer expires_in=3600",
    "the bearer instrumentalities clause",       # a plain word, even 16+ chars
    "basic authentication failed",
])
def test_bearer_lookalikes_are_left_alone(text):
    assert m.mask_text(text, "cloud") == text


# ------------------------------------------- 6. rev-unmask review of 06b03b0
@pytest.mark.parametrize("mode", ["cloud", "private"])
def test_json_inside_a_raw_string_masks_users(mode):
    v = m.begin_vault(mode)
    try:
        out = m.mask_doc({"_raw": '{"user":"jchen","TargetUserName":"mwong_adm"}'}, mode)
    finally:
        m.end_vault()
    assert "jchen" not in out["_raw"] and "mwong_adm" not in out["_raw"]
    assert v.unmask_text(out["_raw"]) == '{"user":"jchen","TargetUserName":"mwong_adm"}'


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, real", [
    ("An account failed to log on.\r\nAccount Name:\t\tjchen\r\nAccount Domain:\t\tCORP", "jchen"),
    ("Target User Name: mwong_adm", "mwong_adm"),
    ("<Data Name='TargetUserName'>jchen</Data><Data Name='LogonType'>3</Data>", "jchen"),
    ('<Data Name="SubjectUserName">jchen</Data>', "jchen"),
    (r"logon by CORP\jchen from x", "jchen"),
    ("sshd user:jchen accepted", "jchen"),
    ('{"user": "CORP\\jchen"} broken', "jchen"),
])
def test_windows_and_colon_forms_mask_users(mode, text, real):
    v = m.begin_vault(mode)
    try:
        out = m.mask_text(text, mode)
    finally:
        m.end_vault()
    assert real not in out, out
    assert v.unmask_text(out) == text


def test_windows_secret_data_is_redacted():
    assert m.mask_text("<Data Name='Password'>hunter2</Data>", "cloud") == "<Data Name='Password'>[REDACTED]</Data>"


@pytest.mark.parametrize("text", [
    "login=failed account=disabled owner=nobody user=- Account Name: -",
    r"NT AUTHORITY\SYSTEM HKLM\SOFTWARE\Run C:\Users\Public",
    '| eval user=coalesce(u, "x") | where user!=src_user',
    "oid 1.3.6.1.4.1.311.21.8 version 10.0.19041.1 v1.2.3.4",
])
@pytest.mark.parametrize("mode", ["cloud", "private"])
def test_state_words_spl_and_version_numbers_stay(mode, text):
    m.begin_vault(mode)
    try:
        assert m.mask_text(text, mode) == text
    finally:
        m.end_vault()


def test_a_four_part_version_is_masked_like_an_ip():
    """Over-masking `Version=1.0.0.0` costs nothing; `Version: 10.1.2.3` missed is a leak."""
    assert m.mask_text("Version=1.0.0.0 ver=10.4.5.6 from 10.9.8.7", "cloud") ==         "Version=1.0.0.x ver=10.4.5.x from 10.9.8.x"


def _old_mask_known(v, text):
    """The pre-optimisation mask_known: one alternation over every value."""
    reals = {r.lower(): t for (_s, r), (t, _n) in v._fwd.items() if r}
    alts = "|".join(m.re.escape(r) for r in sorted(reals, key=len, reverse=True))
    rx = m.re.compile(rf"(?<![\w.@*#-])(?:{alts})(?![\w@*#-])", m.re.I)
    return rx.sub(lambda mm: reals.get(mm.group(0).lower(), "[REDACTED]"), text)


def test_mask_known_prefilter_matches_the_full_alternation():
    v = m.begin_vault("cloud")
    try:
        for u in ("jchen", "j.chen", "a.b.c.d.e", "Ünal", "x-y", "j chen", "10.1.2.3", "bob@corp.com"):
            v.token(u[:1] + "***", u)
        texts = ["JChen. j.chen.smith a.b.c.d.e.f ünal x-y-z (j chen) 10.1.2.3.4 10.1.2.3",
                 "jchenx xjchen j.chen@ bob@corp.com. BOB@CORP.COM", "", "no hits here"]
        for t in texts:
            assert v.mask_known(t) == _old_mask_known(v, t), t
    finally:
        m.end_vault()


def test_mask_known_is_fast_with_many_values():
    import time
    v = m.begin_vault("cloud")
    try:
        for i in range(20000):
            v.token("u***", f"u{i}_name{i}")
        text = " ".join(f"line {i} user u{i % 50}_name{i % 50} ok." for i in range(20000))
        t = time.time()
        out = v.mask_known(text)
        assert time.time() - t < 2
        assert "u7_name7" not in out
    finally:
        m.end_vault()


def test_a_placeholder_right_after_a_tag_is_restored():
    """`>j***n#1<` used to be read as the shape `>j***n`, so the XML value
    could never be restored (cloud only: private shapes start with 2 chars)."""
    v = m.begin_vault("cloud")
    try:
        assert v.unmask_text(f"<b>{v.token('j***n', 'jchen')}</b>") == "<b>jchen</b>"
    finally:
        m.end_vault()


# ---------------------------------------- 7. one vault per thread (MCP)
def test_each_thread_sees_only_its_own_vault():
    import threading
    started, results = threading.Barrier(2), {}

    def req(name, real):
        v = m.begin_vault("cloud")
        try:
            started.wait()            # both vaults active at the same time
            tok = m.mask_doc({"user": real}, "cloud")["user"]
            started.wait()
            results[name] = (m.active_vault() is v, v.unmask_text(tok), len(v))
        finally:
            m.end_vault()

    ts = [threading.Thread(target=req, args=("a", "jchen")), threading.Thread(target=req, args=("b", "jdoe1"))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert results == {"a": (True, "jchen", 1), "b": (True, "jdoe1", 1)}
    assert m.active_vault() is None


def test_a_process_vault_is_seen_by_threads_without_their_own():
    import threading
    v = m.Vault()
    m.activate(v)
    try:
        seen = []
        t = threading.Thread(target=lambda: seen.append(m.active_vault()))
        t.start()
        t.join()
        assert seen == [v]
        m.begin_vault("airgapped")     # this thread: explicitly no vault
        assert m.active_vault() is None
        m.end_vault()                  # ends this thread's slot only
        assert m.active_vault() is v
    finally:
        m.deactivate()
    assert m.active_vault() is None


def test_end_vault_in_one_thread_keeps_the_process_default_for_others():
    import threading
    v = m.Vault()
    m.activate(v)
    seen = []

    def other():
        m.begin_vault("cloud")
        m.end_vault()
        seen.append(m.active_vault())
    t = threading.Thread(target=other)
    t.start()
    t.join()
    assert seen == [v] and m.active_vault() is v
    m.deactivate()
    assert m.active_vault() is None


def test_security_id_label_masks_the_account():
    v = m.begin_vault("cloud")
    try:
        out = m.mask_text("Subject:\r\n\tSecurity ID:\t\tCORP\\jchen8\r\n", "cloud")
    finally:
        m.end_vault()
    assert "jchen8" not in out and "CORP\\" in out and v.unmask_text(out).count("jchen8") == 1


# ---------------------------- 8. rev-unmask review of d75ed4a + 169d435
@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, expect", [
    # a secret nested in a non-secret pair's value
    ("url=https://h/x?password=hunter22&y=1", "url=https://h/x?password=[REDACTED]&y=1"),
    ("connstr=Server=x;User Id=bob;Password=hunter22;", "connstr=Server=x;User Id=b***b#1;Password=[REDACTED];"),
    # CLI
    ("app --password=s3cret --password s3cret2 -token abc",
     "app --password=[REDACTED] --password [REDACTED] -token [REDACTED]"),
    ("mysql -u root -phunter22 db", "mysql -u root -p[REDACTED] db"),
    ("mysqldump -p mydb", "mysqldump -p mydb"),                      # spaced: a prompt, not a password
    ("nc -p 8080 host", "nc -p 8080 host"),                          # not mysql: a port
    # key names
    ("pass=a1 passphrase=b2 SECRET_KEY=c3 aws_secret_access_key=d4 PGPASSWORD=e5 credentials=f6 auth=g7",
     "pass=[REDACTED] passphrase=[REDACTED] SECRET_KEY=[REDACTED] aws_secret_access_key=[REDACTED] "
     "PGPASSWORD=[REDACTED] credentials=[REDACTED] auth=[REDACTED]"),
    ("bypass=1 compass=2 passed=3 oauth=x auth_type=basic", "bypass=1 compass=2 passed=3 oauth=x auth_type=basic"),
    # URL-encoded, prose
    ("password%3Dhunter22&x=1", "password%3D[REDACTED]&x=1"),
    ("token: the next step", "token: the next step"),
    ("token: abc123", "token: [REDACTED]"),
])
def test_secret_forms_from_review(mode, text, expect):
    m.begin_vault(mode)
    try:
        assert m.mask_text(text, mode) == expect
    finally:
        m.end_vault()


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, user, secret", [
    ("curl -u bob_ops:hunter22 https://x", "bob_ops", "hunter22"),
    ("curl --user=bob_ops:hunter22 https://x", "bob_ops", "hunter22"),
    ("git clone https://bob_ops:hunter22@git.corp/x.git", "bob_ops", "hunter22"),
])
def test_credentials_in_curl_and_urls(mode, text, user, secret):
    v = m.begin_vault(mode)
    try:
        out = m.mask_text(text, mode)
    finally:
        m.end_vault()
    assert secret not in out and user not in out and "[REDACTED]" in out
    assert user in v.unmask_text(out) and secret not in v.unmask_text(out)  # the password never comes back


def test_new_secret_names_apply_to_structured_fields():
    out = m.mask_doc({"PGPASSWORD": "x", "aws_secret_access_key": "y", "passphrase": "z", "auth": "q",
                      "bypass": "keep", "oauth": "keep", "compass": "keep"}, "private")
    assert out == {"PGPASSWORD": "[REDACTED]", "aws_secret_access_key": "[REDACTED]", "passphrase": "[REDACTED]",
                   "auth": "[REDACTED]", "bypass": "keep", "oauth": "keep", "compass": "keep"}


@pytest.mark.parametrize("text, expect", [
    ("sent bearer abc12345 ok", "sent [AUTH_REDACTED] ok"),        # 8+ with a digit, no header
    ("sent bearer abc_defgh ok", "sent [AUTH_REDACTED] ok"),
    ("the bearer instrumentalities", "the bearer instrumentalities"),  # plain word
    ("token_type=bearer pwdLastSet=13300000", "token_type=bearer pwdLastSet=13300000"),
])
def test_bare_bearer_without_header(text, expect):
    assert m.mask_text(text, "cloud") == expect


# ------------------------------------------- 9. rev-unmask re-review of 0edfe79
def _mask_and_restore(text, mode):
    v = m.begin_vault(mode)
    try:
        out = m.mask_text(text, mode)
        return out, v.unmask_text(out)
    finally:
        m.end_vault()


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, real", [
    ("源地址10.1.2.3的连接", "10.1.2.3"),
    ("邮箱bob@corp.com已发送", "bob@corp.com"),
    ("源2001:db8:1:2::5的", "2001:db8:1:2::5"),
    ("用户user=jchen登录", "jchen"),
    (r"域账户CORP\jchen登录", "jchen"),
])
def test_values_glued_to_cjk_text_are_masked(mode, text, real):
    out, back = _mask_and_restore(text, mode)
    assert real not in out, out
    assert back == text


def test_secret_and_phone_glued_to_cjk_text():
    assert m.mask_text("密码password=hunter22已更改", "cloud") == "密码password=[REDACTED]已更改"
    assert m.mask_text("手机13812345678的用户", "cloud") == "手机[PHONE_REDACTED]的用户"


@pytest.mark.parametrize("mode", ["cloud", "private"])
def test_ip_with_a_port_is_masked_but_oids_are_not(mode):
    out, back = _mask_and_restore("tcpdump 10.1.2.3.443 > 10.1.2.4.51234 peer=10.1.2.3.5", mode)
    assert "10.1.2.3" not in out and "10.1.2.4" not in out and ".443 > " in out
    assert back == "tcpdump 10.1.2.3.443 > 10.1.2.4.51234 peer=10.1.2.3.5"
    oids = "oid 1.3.6.1.4.1.311.21 2.16.840.1.113730.3 1.3.6.1.2"
    assert m.mask_text(oids, mode) == oids


@pytest.mark.parametrize("text", ["Version: 10.1.2.3", '{"version": "10.4.5.6"}', "ver=10.4.5.6"])
def test_an_ip_after_a_version_label_is_masked(text):
    assert ".x" in m.mask_text(text, "cloud")


@pytest.mark.parametrize("mode", ["cloud", "private"])
def test_service_accounts_named_like_fields_are_masked(mode):
    out, _ = _mask_and_restore("user=testuser user=svc_backup_user account=service_account where user!=src_user", mode)
    for real in ("testuser", "svc_backup_user", "service_account"):
        assert real not in out
    assert out.endswith("where user!=src_user")


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, real", [
    (r"Corp\jchen logged on", "jchen"),
    (r"corp\jdoe1 logged on", "jdoe1"),
    (r"C:\Users\mwong\Desktop\x.txt", "mwong"),
    ("/home/kli01/.ssh/id_rsa", "kli01"),
    ("/Users/jchen/Library", "jchen"),
])
def test_domain_and_profile_paths_mask_the_user(mode, text, real):
    out, back = _mask_and_restore(text, mode)
    assert real not in out, out
    assert back == text


@pytest.mark.parametrize("text", [
    r"logs\app.log C:\Users\Public HKCU\Software NT AUTHORITY\NETWORK SERVICE",
    r'| rex "(?<n>\d+)\s" | eval x="index\.html"',
    "Account Name:\t\tNETWORK SERVICE\r\nAccount Name: LOCAL SERVICE",
])
def test_paths_builtins_and_regex_escapes_stay(text):
    m.begin_vault("cloud")
    try:
        assert m.mask_text(text, "cloud") == text
    finally:
        m.end_vault()


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text", [
    "<Data Name='TargetUserName' Type='s'>jchen</Data>",
    'x {\\"user\\":\\"jchen\\"} y',
    'x <Data Name=\\"TargetUserName\\">jchen</Data> y',
])
def test_xml_attributes_and_escaped_json(mode, text):
    out, back = _mask_and_restore(text, mode)
    assert "jchen" not in out, out
    assert back == text


def test_escaped_json_secret_is_redacted():
    assert m.mask_text('x {\\"password\\":\\"hunter22\\"} y', "cloud") == 'x {\\"password\\":\\"[REDACTED]\\"} y'


def test_unicode_usernames_still_masked():
    out, back = _mask_and_restore(r"用户user=张三 来自CORP\李四 了", "cloud")
    assert "张三" not in out and "李四" not in out and back == r"用户user=张三 来自CORP\李四 了"


# --------------------------------------- 10. rev-unmask review of ca716d2
@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, expect", [
    ("password:\n  hunter22\nnext", "password:\n  [REDACTED]\nnext"),       # value on the next line
    ("password=\r\nhunter22", "password=\r\n[REDACTED]"),
    ("password=ab;cd ok", "password=[REDACTED]"),                        # one password with a ;
    ("password=ab&cd ok", "password=[REDACTED]"),
    ("Password=hunter22;Database=y", "Password=[REDACTED];Database=y"),     # ; then the next key
    ("?token=abc&y=1", "?token=[REDACTED]&y=1"),
    ("Password=hunter22;", "Password=[REDACTED];"),
    ("mysql -u root -phunter22 db", "mysql -u root -p[REDACTED] db"),
    ("mysql -u root -p mydb", "mysql -u root -p mydb"),                     # a prompt + the db name
])
def test_ca716d2_review_secret_forms(mode, text, expect):
    assert m.mask_text(text, mode) == expect


def test_a_blank_line_after_the_separator_is_not_crossed():
    assert m.mask_text("password:\n\nnext paragraph", "cloud") == "password:\n\nnext paragraph"


# ---------------------------------- 11. rev-unmask review of 3b8f75e + re.ASCII
B = chr(92)  # a literal backslash, spelled out so no quoting layer can eat it


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, real", [
    ("user=CORP" + B + "jchen", "jchen"),                 # 4-char domain
    ("User: CORP" + B + "jchen", "jchen"),
    ("user=CORPORATE" + B + "jchen1", "jchen1"),          # 5+-char domain
    ('user="CORPORATE' + B + 'jchen1"', "jchen1"),
    ("logon CORP" + B + "müller_ü", "müller_ü"),           # accented user after a domain
])
def test_domain_user_values_mask_the_user_part(mode, text, real):
    out, back = _mask_and_restore(text, mode)
    assert real not in out, out
    assert "CORP" in out and back == text


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text", [
    "sshd: user:jchen6 accepted",
    "url=https://h/x?user=jchen6&y=1",
    "msg=user=jchen6",
    "note: user=jchen6",
])
def test_a_non_user_key_cannot_swallow_the_user_pair(mode, text):
    out, back = _mask_and_restore(text, mode)
    assert "jchen6" not in out, out
    assert back == text


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("name", ["müller_ü", "jürgen.weiß", "Ólafur", "renée-claire"])
def test_accented_names_are_masked_whole(mode, name):
    out, back = _mask_and_restore(f"x user={name} y", mode)
    assert name not in out and name[2:] not in out, out
    assert back == f"x user={name} y"


@pytest.mark.parametrize("mode", ["cloud", "private"])
def test_short_accented_names_are_masked_whole(mode):
    out, back = _mask_and_restore("user=josé", mode)
    assert out == "user=j***é#1" and back == "user=josé"


# ------------------------------------------ 12. user decision + item 5 lows
@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("name, shape", [("bob", "b***b"), ("liu", "l***u"), ("wang", "w***g"),
                                         ("jo", "j*"), ("j", "j*"), ("张三", "张*"),
                                         ("root", "r***t"), ("admin", None)])
def test_private_masks_short_names_like_cloud(mode, name, shape):
    """Private used to pass names of 4 characters or fewer through in clear.
    root / admin are masked like any account in both modes (not stop words)."""
    v = m.begin_vault(mode)
    try:
        tok = m.mask_doc({"user": name}, mode)["user"]
        assert name not in tok or len(name) == 1
        if shape:
            assert tok == f"{shape}#1"
        assert v.unmask_text(tok) == name
        assert v.unmask_spl(f"search user={tok}") == f'search user="{name}"'
    finally:
        m.end_vault()


def test_private_short_names_keep_distinct_numbers():
    v = m.begin_vault("private")
    try:
        a, b = m.mask_doc({"user": "bob"}, "private")["user"], m.mask_doc({"user": "barb"}, "private")["user"]
        assert (a, b) == ("b***b#1", "b***b#2")
        assert v.unmask_text(f"{a} {b}") == "bob barb"
        assert v.unresolved("search user=b***b") == ["b***b"]   # ambiguous bare shape still refused
    finally:
        m.end_vault()


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, real", [
    ("mail josé@müller.de ok", "josé@müller.de"),
    ("contact 张三@例子.公司 please", "张三@例子.公司"),
    ("源地址１０．１．２．３的连接", "１０．１．２．３"),
])
def test_idn_emails_and_full_width_ips(mode, text, real):
    out, back = _mask_and_restore(text, mode)
    assert real not in out, out
    assert back == text   # restores the original characters, not an ASCII rewrite


def test_full_width_colon_separator():
    out, back = _mask_and_restore("user：张三丰", "cloud")
    assert "张三丰" not in out and back == "user：张三丰"


@pytest.mark.parametrize("mode", ["cloud", "private"])
def test_escaped_quote_in_a_user_value_round_trips(mode):
    text = 'user="j' + B + '"chen7"'
    out, back = _mask_and_restore(text, mode)
    assert "chen7" not in out and m.strip_tokens(out) != out  # a recognisable placeholder
    assert back == text


def test_wildcards_and_placeholders_are_not_cut_into():
    for text in ("user=a*", "user=jchen*", "user=j***n", "user=j.***n#1"):
        assert m.mask_text(text, "cloud") == text, text


# ------------------------------------- 13. display names, mixed script, j*
@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, real", [
    ("Account Name:\t\tJosé García\r\nAccount Domain:\t\tCORP", "García"),
    ("User Name: José García", "García"),
    ("Target User Name: Ivan Petrov\tTarget Domain: CORP", "Petrov"),
    ("Account Name: jchen Account Domain: CORP", "jchen"),       # flattened: stop at the next label
])
def test_display_names_after_windows_labels(mode, text, real):
    out, back = _mask_and_restore(text, mode)
    assert real not in out, out
    assert ("CORP" in out) == ("CORP" in text) and back == text


def test_key_value_forms_stay_sam_only():
    out, _ = _mask_and_restore("user=jchen Account Domain: CORP", "cloud")
    assert out == "user=j***n#1 Account Domain: CORP"


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("name", ["Ivan_Петров", "张三.li", "j.chen-ops", "Петров"])
def test_mixed_script_names_are_masked_whole(mode, name):
    out, back = _mask_and_restore(f"user={name} ok", mode)
    for part in name.replace(".", "_").replace("-", "_").split("_"):
        assert len(part) < 3 or part not in out, out
    assert back == f"user={name} ok"


def test_ascii_touching_cjk_still_stops():
    out, back = _mask_and_restore("user=jchen登录 and CORP" + B + "jdoe登录", "cloud")
    assert out == "user=j***n#1登录 and CORP" + B + "j***e#1登录" and back == "user=jchen登录 and CORP" + B + "jdoe登录"


@pytest.mark.parametrize("mode", ["cloud", "private"])
def test_a_short_placeholder_with_its_number_dropped_is_refused(tools_private, mode):
    """`ab` masks as a*#1. A model that writes `user=a*` (number dropped) must
    not run a wildcard over every a-name: run_spl refuses it."""
    tools, executed, traced = tools_private
    tools._rows = lambda ctx, spl, count: executed.append(spl) or [{"user": "ab"}]
    first = json.loads(tools.run_spl(_ctx(), "search index=a"))
    tok = first["rows"][0]["user"]
    assert tok == "a*#1"
    out = json.loads(tools.run_spl(_ctx(), "search index=a user=a*"))
    assert out["error"].startswith("refused") and len(executed) == 1
    tools.run_spl(_ctx(), f"search index=a user={tok}")
    assert executed[-1] == 'search index=a user="ab"'


def test_many_short_names_restore_one_to_one():
    v = m.begin_vault("private")
    try:
        names = [f"{c}{d}" for c in "abc" for d in "xyz"] + [f"b{c}b" for c in "aeiou"]
        toks = [m.mask_doc({"user": n}, "private")["user"] for n in names]
        assert len(set(toks)) == len(names)
        assert [v.unmask_text(t) for t in toks] == names
        assert v.unmask_spl("search " + " OR ".join(f"user={t}" for t in toks)) == \
            "search " + " OR ".join(f'user="{n}"' for n in names)
    finally:
        m.end_vault()
