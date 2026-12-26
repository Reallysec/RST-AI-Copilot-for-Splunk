# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Usernames that only appear in prose (wp-run rc4 leak_check): no field key,
so nothing masked them until the same name was tokenised elsewhere. A bounded
set of known log phrasings now masks them, in both modes."""
from __future__ import annotations

import pytest

import copilot_masking as m

B = chr(92)


def _round_trip(text, mode):
    v = m.begin_vault(mode)
    try:
        out = m.mask_text(text, mode)
        return out, v.unmask_text(out)
    finally:
        m.end_vault()


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, real", [
    # the wp-run cases
    ("sshd[812]: Accepted publickey for deploy from 1.2.3.4 port 22", "deploy"),
    ("sudo: sysadm : TTY=pts/0 ; COMMAND=/bin/ls", "sysadm"),
    ("Failed password for oracle from 10.0.0.9 port 22", "oracle"),
    ("svc_backup copied D:" + B + "Finance" + B + "2026 to share", "svc_backup"),
    ("用户j.chen在10.10.1.5上登录", "j.chen"),
    # the other phrasings
    ("Failed password for invalid user test01 from 10.0.0.9", "test01"),
    ("Invalid user guest1 from 10.0.0.9", "guest1"),
    ("sudo:  sysadm : TTY=pts/0", "sysadm"),
    ("pam_unix(sshd:session): session opened for user deploy by (uid=0)", "deploy"),
    ("pam_unix(su:session): session opened for user root by jchen(uid=1000)", "jchen"),
    ("su: FAILED SU (to oracle) jchen on pts/0", "jchen"),
    ("su: FAILED SU (to oracle) jchen on pts/0", "oracle"),
    ("su: pam_authenticate: Authentication failure for jdoe1", "jdoe1"),
    ("账号mwong_ops登录失败", "mwong_ops"),
    ("job ran as sa-reporting nightly", "sa-reporting"),
])
def test_prose_usernames_are_masked_and_restore(mode, text, real):
    out, back = _round_trip(text, mode)
    assert real not in out, out
    assert back == text


@pytest.mark.parametrize("mode", ["cloud", "private"])
def test_root_after_for_is_masked_like_any_account(mode):
    out, back = _round_trip("Accepted password for root from 1.2.3.4", mode)
    assert "root" not in out and back == "Accepted password for root from 1.2.3.4"


@pytest.mark.parametrize("text", [
    "for example from the docs",                       # no sshd context
    "Failed password for invalid user  from host1",    # empty user: "invalid" isn't one
    "sa_password=[REDACTED] svc_name=y",               # a key, not an account
    "svc_ is a prefix",                                 # too short after the prefix
    "用户名和密码",                                     # a CJK word, no Latin name
])
def test_prose_lookalikes_stay(text):
    m.begin_vault("cloud")
    try:
        assert m.mask_text(text, "cloud") == text
    finally:
        m.end_vault()


def test_failed_password_for_invalid_user_masks_the_user_not_invalid():
    out, _ = _round_trip("Failed password for invalid user test01 from 10.0.0.9", "cloud")
    assert out.startswith("Failed password for invalid user t***1#1 from ")


def test_placeholders_in_prose_are_not_cut_into():
    text = "Accepted publickey for d***y#1 from 1.2.3.x#1"
    m.begin_vault("cloud")
    try:
        assert m.mask_text(text, "cloud") == text
    finally:
        m.end_vault()


# ------------------------------------- rev-unmask Lows: prose over-masking
@pytest.mark.parametrize("text", [
    "Invalid user input from client",
    "Accepted cookies for analytics from browser",
    "su: FAILED SU (to me)",
    "用户ID为空", "账号API已停用", "账户UID",
    "The svc_name field is required", "set the sa_timeout setting", "svc_backup字段为空",
])
def test_prose_false_positives_are_left_alone(text):
    m.begin_vault("cloud")
    try:
        assert m.mask_text(text, "cloud") == text
    finally:
        m.end_vault()


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, real", [
    ("Invalid user input from 10.1.2.3", "input"),
    ("Accepted publickey for analytics from bastion.corp.local", "analytics"),
    ("Failed password for oracle from 2001:db8::5", "oracle"),
    ("su: FAILED SU (to jdoe1)", "jdoe1"),
    ("用户Bob登录", "Bob"), ("账号j.chen已停用", "j.chen"),
    ("svc_backup copied the file", "svc_backup"),
])
def test_real_names_still_masked_next_to_those_rules(mode, text, real):
    out, back = _round_trip(text, mode)
    assert real not in out, out
    assert back == text


# ---------------------------- svc_ inside a path; connection-string users
@pytest.mark.parametrize("text", ["C:/svc_tools/run.exe", "/opt/svc_x/bin", "D:" + B + "svc_tools" + B + "x"])
def test_service_name_as_a_middle_path_segment_stays(text):
    m.begin_vault("cloud")
    try:
        assert m.mask_text(text, "cloud") == text
    finally:
        m.end_vault()


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, real, restored", [
    ("run /opt/svc_backup", "svc_backup", "run /opt/svc_backup"),       # last segment: a name
    ("Server=db1;Database=hr;Uid=hr_app;Pwd=s3cret;", "hr_app", "Server=db1;Database=hr;Uid=hr_app;Pwd=[REDACTED];"),
    ("Server=db1;User Id=bob_ro;Password=x;", "bob_ro", "Server=db1;User Id=bob_ro;Password=[REDACTED];"),
    ("Data Source=x;UserID=j.chen;PWD=y", "j.chen", "Data Source=x;UserID=j.chen;PWD=[REDACTED]"),
    ("Server=x;User ID=John Doe;Password=p", "John Doe", "Server=x;User ID=John Doe;Password=[REDACTED]"),
    ("Uid=hr_app", "hr_app", "Uid=hr_app"),
])
def test_service_and_connection_string_users_mask_and_restore(mode, text, real, restored):
    out, back = _round_trip(text, mode)
    assert real not in out, out
    assert back == restored   # the user comes back; the paired password never does


@pytest.mark.parametrize("text", ["uid=1000 auid=1000", "type=USER_LOGIN uid=1000", "Uid=0;"])
def test_numeric_uids_are_not_connection_string_users(text):
    assert m.mask_text(text, "cloud") == text


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, real, rest", [
    ("userid=jchen src=10.1.2.3 action=failed", "jchen", " action=failed"),
    ("UserID=jchen status=ok", "jchen", " status=ok"),
    ("uid=jchen action=login", "jchen", " action=login"),
    ("user_id=jchen x", "jchen", " x"),
    ("User Id=bob_ro logged on from 10.1.2.3", "bob_ro", " logged on from "),
])
def test_kv_user_ids_mask_one_word(mode, text, real, rest):
    out, back = _round_trip(text, mode)
    assert real not in out and rest in out, out   # the name only, not the words after it
    assert back == text


# ------------------- connection-string secrets with spaces; auditd uid forms
@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, expect", [
    ("Server=s;Uid=sqlsvc1;Pwd=p@ss word;Database=d", ";Pwd=[REDACTED];Database=d"),
    ('Server=s;Password="a;b c";Database=d', ';Password="[REDACTED]";Database=d'),
    ("Driver={x};Pwd={a b;c};Db=d", ";Pwd={[REDACTED]};Db=d"),
    ("Password=p q;Server=s", "Password=[REDACTED];Server=s"),
])
def test_connstr_secret_runs_to_the_separator(mode, text, expect):
    out, _ = _round_trip(text, mode)
    assert expect in out, out   # the whole secret, up to the separator, is gone


def test_secret_outside_a_connstr_still_ends_at_whitespace():
    out, back = _round_trip("password=hunter2 user=xq_ops", "cloud")
    assert out.startswith("password=[REDACTED] user=") and "xq_ops" not in out
    assert back == "password=[REDACTED] user=xq_ops"


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text", ['UID="jchen" AUID="mwong_ops"', "uid=jchen auid=mwong_ops",
                                  "userid=jchen x", "User ID=John Doe;Pwd=secret1;"])
def test_auditd_and_kv_user_forms(mode, text):
    out, back = _round_trip(text, mode)
    for real in ("jchen", "mwong_ops", "John Doe"):
        assert real not in out, out
    assert back == text.replace("secret1", "[REDACTED]")
    if text == "userid=jchen x":
        assert out.endswith(" x")


@pytest.mark.parametrize("text", ["uid=1000(jchen0)", 'AUID="1000"'])
def test_numeric_uid_stays_even_with_a_suffix(text):
    out = m.mask_text(text, "cloud")
    assert out.startswith(text[:9]), out


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, real, rest", [
    ("msg=login User ID=John Doe from 1.2.3.4", "John Doe", " from "),
    ("UserID=José García logged on", "José García", " logged on"),
    ("uid=jchen Failed login", "jchen", " Failed login"),        # lowercase first word: one word
    ("userid=jchen src=x", "jchen", " src=x"),
])
def test_title_case_names_outside_a_connstr(mode, text, real, rest):
    out, back = _round_trip(text, mode)
    assert real not in out and rest in out, out
    assert back == text


# ------------------------------------------- final: secret tails, full names
@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, expect", [
    ("Password=lastone with space", "Password=[REDACTED]"),
    ("pwd=a b c src=1.2.3.4", "pwd=[REDACTED] src="),
    ("login password=hunter2 user=xq_ops", "password=[REDACTED] user="),
    ("app --password=s3cret --password s3cret2 -token abc",
     "app --password=[REDACTED] --password [REDACTED] -token [REDACTED]"),
    ("| eval password=x | stats count", "password=[REDACTED] | stats count"),
    ("sudo: x : TTY=pts/0 ; PWD=/root ; USER=root", "; PWD=/"),          # a path: not redacted
    ("mysql -u root -phunter22 db", "-p[REDACTED] db"),
    ("token: the next step", "token: the next step"),
])
def test_secret_values_fail_closed_up_to_the_next_key(mode, text, expect):
    m.begin_vault(mode)
    try:
        out = m.mask_text(text, mode)
    finally:
        m.end_vault()
    assert expect in out, out
    for leak in ("lastone", "with space", "a b c", "hunter2", "s3cret"):
        assert leak not in out


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, real, rest", [
    ("User ID=John Doe from 1.2.3.4", "John Doe", " from "),
    ("UserID=José García López logged on", "García López", " logged on"),
    ("uid=Seán O’Brien, ok", "O’Brien", ", ok"),
    ("uid=jchen Failed", "jchen", " Failed"),
    ("uid=j.chen Failed", "j.chen", " Failed"),
])
def test_title_case_full_names(mode, text, real, rest):
    out, back = _round_trip(text, mode)
    assert real not in out and rest in out, out
    assert back == text


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, real, rest", [
    ("userid=Bob Logged in", "Bob", " Logged in"),                   # status words end the name
    ("UserID=Admin Login Failed", "Admin", " Login Failed"),
    ("uid=Jchen Status Ok", "Jchen", " Status Ok"),
    ("User ID=Mary Ann Van Der Berg Smith from 10.1.2.3", "Mary Ann Van Der Berg Smith", " from "),
    ("User ID=Ludwig van Beethoven logged on", "Ludwig van Beethoven", " logged on"),
    ("UserID=Ana de la Cruz, ok", "Ana de la Cruz", ", ok"),
])
def test_title_case_names_stop_at_status_words_and_keep_particles(mode, text, real, rest):
    out, back = _round_trip(text, mode)
    assert real not in out and rest in out, out
    assert back == text


# ------------- ent rc4: a path with a space is not DOMAIN\user (Mi***t)
WINWORD = "C:" + B + "Program Files" + B + "Microsoft Office" + B + "root" + B + "Office16" + B + "WINWORD.EXE"


@pytest.mark.parametrize("mode", ["private", "cloud"])
def test_program_files_path_is_not_masked_as_a_user(mode):
    """The exact ent field: `Files` + `Microsoft` matched DOMAIN-backslash-user."""
    v = m.begin_vault(mode)
    try:
        doc = {"parent_process": WINWORD, "dest": "WS-FIN-07", "mitre": "T1059.001 PowerShell"}
        assert m.mask_doc(doc, mode) == doc
        assert m.mask_text('{"parent_process": "' + WINWORD.replace(B, B + B) + '"}', mode) == \
            '{"parent_process": "' + WINWORD.replace(B, B + B) + '"}'
        for text in ("proc=C:" + B + "Program Files (x86)" + B + "Google Chrome" + B + "chrome.exe",
                     "ran " + WINWORD + " /n"):
            assert m.mask_text(text, mode) == text
        assert len(v) == 0
    finally:
        m.end_vault()


@pytest.mark.parametrize("mode", ["private", "cloud"])
def test_profile_path_masks_only_the_user(mode):
    text = "C:" + B + "Users" + B + "j.chen" + B + "AppData" + B + "Roaming" + B + "Microsoft" + B + "x"
    out, back = _round_trip(text, mode)
    assert "j.chen" not in out and "Microsoft" in out and back == text


@pytest.mark.parametrize("mode", ["private", "cloud"])
def test_domain_user_outside_a_path_still_masks(mode):
    out, back = _round_trip("msg=logon CORP" + B + "mwong_ops from 10.1.2.3", mode)
    assert "mwong_ops" not in out and back == "msg=logon CORP" + B + "mwong_ops from 10.1.2.3"


@pytest.mark.parametrize("mode", ["private", "cloud"])
@pytest.mark.parametrize("text", [
    'msg="copied C:' + B + 'temp' + B + 'x.txt by CORP' + B + 'jchen"',
    "C:" + B + "Windows" + B + "System32 run by CORP" + B + "jchen",
    "process C:/tools/x.exe started by CORP" + B + "jchen today",
    "cmd=type C:" + B + "a.txt & runas /user:CORP" + B + "jchen",
])
def test_domain_user_after_an_earlier_path_still_masks(mode, text):
    out, back = _round_trip(text, mode)
    assert "jchen" not in out, out
    assert back == text


@pytest.mark.parametrize("text", [
    "x " + "C:" + B + "Program Files" + B + "Microsoft Office" + B + "root" + B + "Office16" + B + "WINWORD.EXE",
    "C:" + B + "Program Files (x86)" + B + "Google Chrome" + B + "chrome.exe",
])
def test_paths_with_spaces_stay(text):
    m.begin_vault("private")
    try:
        assert m.mask_text(text, "private") == text
    finally:
        m.end_vault()
