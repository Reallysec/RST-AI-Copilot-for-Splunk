# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""An IP placeholder right after `@` (rc4, found on esv): `ssh jchen@10.1.2.3`
masked to `jchen@10.1.2.x#1`, and the token was never restored because the
placeholder boundary excluded `@` for every shape. IP shapes may now follow
`@`; user / email shapes still may not.
"""
from __future__ import annotations

import pytest

import copilot_masking as m


def _round_trip(text, mode):
    v = m.begin_vault(mode)
    try:
        out = m.mask_text(text, mode)
        return v, out, v.unmask_text(out)
    finally:
        m.end_vault()


@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, real", [
    ("ssh jchen@10.1.2.3 -p 22", "10.1.2.3"),
    ("GET https://svc:hunter22@10.20.30.42/api", "10.20.30.42"),
    ("ssh root@2001:db8:1:2::5 -i k", "2001:db8:1:2::5"),
    ("ssh jchen@１０．１．２．３", "１０．１．２．３"),
])
def test_ip_after_at_round_trips(mode, text, real):
    _v, out, back = _round_trip(text, mode)
    assert real not in out, out
    expect = text.replace("hunter22", "[REDACTED]")   # the password is never restorable
    assert back == expect


@pytest.mark.parametrize("mode", ["cloud", "private"])
def test_unmask_spl_restores_ip_after_at(mode):
    v = m.begin_vault(mode)
    try:
        tok = m.mask_text("10.1.2.3", mode)
        assert v.unmask_spl(f'search index=a "jchen@{tok}"') == 'search index=a "jchen@10.1.2.3"'
        assert v.unmask_spl(f"search index=a dest=svc@{tok}") == 'search index=a dest=svc@10.1.2.3'
        assert v.unresolved(f"search index=a dest=svc@{tok}") == []
    finally:
        m.end_vault()


def test_user_placeholder_after_at_is_not_restored():
    """`x@j***n#1` is the tail of an email-like string, not this run's user."""
    v = m.begin_vault("cloud")
    try:
        tok = m.mask_doc({"user": "jchen"}, "cloud")["user"]
        assert tok == "j***n#1"
        assert v.unmask_text(f"x@{tok}") == f"x@{tok}"
        assert v.unmask_text(f"x {tok}") == "x jchen"
    finally:
        m.end_vault()


# ------------------------------------- IPv6 followed by a separator colon
@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text", [
    "scp f root@2001:db8::5:/tmp/x",
    "ssh -p 22 [2001:db8::5]:22",
    "peer 2001:db8::5:",
])
def test_ipv6_before_a_separator_colon_is_masked(mode, text):
    _v, out, back = _round_trip(text, mode)
    assert "db8::5" not in out and "::x#1" in out, out
    assert back == text


@pytest.mark.parametrize("text", ["at 12:34:56: done", "mac aa:bb:cc:dd:ee:ff: x", "::1 local"])
def test_times_macs_and_loopback_are_not_ipv6(text):
    assert m.mask_text(text, "cloud") == text


# ------------- restored IPs: bare only when glued to the text before them
@pytest.mark.parametrize("mode", ["cloud", "private"])
def test_unmask_spl_bare_only_when_glued(mode):
    v = m.begin_vault(mode)
    try:
        ip = m.mask_text("10.1.2.3", mode)
        ip2 = m.mask_text("10.1.9.9", mode)
        v6 = m.mask_text("2001:db8::5", mode)
        fw = m.mask_text("\uff11\uff10\uff0e\uff11\uff0e\uff12\uff0e\uff13", mode)
        user = m.mask_doc({"user": "j chen"}, mode)["user"]
        # glued: bare, no quote mid-term
        assert v.unmask_spl(f"search dest=x@{ip}") == "search dest=x@10.1.2.3"
        assert v.unmask_spl(f"search url=http://{ip}/p") == "search url=http://10.1.2.3/p"
        assert v.unmask_spl(f"search host=x@{fw}") == "search host=x@\uff11\uff10\uff0e\uff11\uff0e\uff12\uff0e\uff13"
        # not glued: a string literal, valid in search, where, eval, IN
        assert v.unmask_spl(f"search src_ip={ip}") == 'search src_ip="10.1.2.3"'
        assert v.unmask_spl(f"search index=a | where src_ip={ip}") == 'search index=a | where src_ip="10.1.2.3"'
        assert v.unmask_spl(f'search index=a | where cidrmatch("10.1.0.0/16", {ip})') == \
            'search index=a | where cidrmatch("10.1.0.0/16", "10.1.2.3")'
        assert v.unmask_spl(f"search src_ip IN ({ip}, {ip2})") == 'search src_ip IN ("10.1.2.3", "10.1.9.9")'
        assert v.unmask_spl(f"search src={v6}") == 'search src="2001:db8::5"'
        # already quoted: unchanged; a name: quoted
        assert v.unmask_spl(f'search msg="from {ip} ok"') == 'search msg="from 10.1.2.3 ok"'
        assert v.unmask_spl(f"search user={user}") == 'search user="j chen"'
    finally:
        m.end_vault()


def test_a_bracketed_ipv6_value_stays_quoted():
    """`[ ]` open a subsearch in SPL: a bracketed value is never inserted bare."""
    v = m.begin_vault("cloud")
    try:
        v.add(["2001:db8:0:0::x", 9, "[2001:db8::5]"])
        assert v.unmask_spl("search dest=x@2001:db8:0:0::x#9") == 'search dest=x@"[2001:db8::5]"'
    finally:
        m.end_vault()


def test_an_ip_token_with_non_ip_characters_stays_quoted():
    """Only a value made of address characters goes in bare; anything else
    (a mis-filed entry) is quoted like any other value."""
    v = m.begin_vault("cloud")
    try:
        v.add(["10.1.2.x", 7, "10.1.2.3 | delete"])
        assert v.unmask_spl("search dest=x@10.1.2.x#7") == 'search dest=x@"10.1.2.3 | delete"'
    finally:
        m.end_vault()


def test_guard_accepts_the_restored_forms():
    from copilot_toolguard import is_read_only
    for spl in ("search index=a src=2001:db8::5", "search index=a dest=x@10.1.2.3",
                'search index=a | where cidrmatch("10.1.0.0/16", "10.1.2.3")'):
        assert is_read_only(spl)[0], spl


# ----------------------------------------------------- sudo PWD=/path
@pytest.mark.parametrize("text, expect", [
    ("sudo: x : TTY=pts/0 ; PWD=/root ; USER=root", None),          # a directory: kept
    ("pwd=/hunter2", "pwd=[REDACTED]"),                               # lowercase key: a password
    ("PWD=hunter2", "PWD=[REDACTED]"),                                # not a path
    ("connstr=Server=x;PWD=/x1;", "connstr=Server=x;PWD=[REDACTED];"),  # inside a connstr
    ("GET /a?PWD=/x1&y=1", "GET /a?PWD=[REDACTED]&y=1"),             # inside a query
])
def test_pwd_path_is_not_a_password(text, expect):
    out = m.mask_text(text, "cloud")
    if expect is None:
        assert "PWD=/root" in out, out
    else:
        assert out == expect


# ------------------------------------------- the user on the left of `@`
@pytest.mark.parametrize("mode", ["cloud", "private"])
@pytest.mark.parametrize("text, real", [
    ("ssh jchen@10.1.2.3 -p 22", "jchen"),
    ("login jdoe1@2001:db8::7 ok", "jdoe1"),
    ("scp -P 2222 f.txt deploy@web01:/tmp", "deploy"),
    ("rsync -av x/ backup_ops@[2001:db8::5]:/d", "backup_ops"),
    ("ssh-copy-id -i k.pub admin1@bastion", "admin1"),
    ("GET https://ops_admin:pw1@10.20.30.42/api", "ops_admin"),
])
def test_user_before_at_is_masked_and_restores(mode, text, real):
    v, out, back = _round_trip(text, mode)
    assert real not in out, out
    assert back == text.replace("pw1", "[REDACTED]")


def test_a_plain_email_is_handled_as_before():
    for mode, masked in (("cloud", "mail ***@bar.com ok"), ("private", "mail f***o@bar.com ok")):
        assert m.mask_text("mail foo@bar.com ok", mode) == masked
        v, out, back = _round_trip("mail foo@bar.com ok", mode)
        assert out == masked.replace(".com ", ".com#1 ") and back == "mail foo@bar.com ok"


@pytest.mark.parametrize("mode", ["cloud", "private"])
def test_unmask_spl_user_glued_to_at_is_bare(mode):
    v = m.begin_vault(mode)
    try:
        out = m.mask_text("ssh jchen@10.1.2.3", mode)          # ssh j***n#1@10.1.2.x#1
        user_tok, ip_tok = out.split()[1].split("@")
        assert v.unmask_spl(f"search dest={user_tok}@{ip_tok}") == "search dest=jchen@10.1.2.3"
        assert v.unmask_spl(f"search user={user_tok}") == 'search user="jchen"'      # not glued: quoted
        odd = m.mask_doc({"user": "j chen"}, mode)["user"]
        assert v.unmask_spl(f"search dest={odd}@{ip_tok}") == 'search dest="j chen"@10.1.2.3'  # not plain: quoted
    finally:
        m.end_vault()


@pytest.mark.parametrize("mode", ["cloud", "private"])
def test_glued_user_tokens_bare_only_when_plain(mode):
    from copilot_toolguard import is_read_only
    v = m.begin_vault(mode)
    try:
        tok = m.mask_doc({"user": "jchen"}, mode)["user"]
        ip = m.mask_text("10.1.2.3", mode)
        assert v.unmask_spl(f"search url=sftp://{tok}@{ip}/in") == "search url=sftp://jchen@10.1.2.3/in"
        assert v.unmask_spl(f"search x=a:{tok}") == "search x=a:jchen"
        hostile = m.mask_doc({"user": "x | delete"}, mode)["user"]
        out = v.unmask_spl(f"search index=a dest={hostile}@{ip}")
        assert out == 'search index=a dest="x | delete"@10.1.2.3'
        assert not is_read_only(out)[0]                     # the guard re-run still refuses it
    finally:
        m.end_vault()
