# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""A placeholder the model wrote WITHOUT its number is never guessed (rc5 ent:
`通知用户 j***n` on m.zhang's triage alert; a unique-fit rule would have shown
j.chen, the wrong person). Analyst-facing text shows it flagged instead; SPL
never gets the flag and run_spl refuses the bare shape."""
from __future__ import annotations

import pytest

import copilot_masking as m


@pytest.fixture
def vault():
    v = m.begin_vault("private")
    m.mask_doc({"user": "j.chen"}, "private")          # j.***n#1
    m.mask_doc({"user": "m.zhang"}, "private")         # m.***g#1
    yield v
    m.end_vault()


@pytest.mark.parametrize("lang, mark", [("zh", "[未还原]"), ("zh-CN", "[未还原]"), ("en", "[unresolved]"),
                                        (None, "[unresolved]")])
def test_marker_text(lang, mark):
    assert m.unresolved_mark(lang) == mark


def test_numberless_shape_is_flagged_never_restored(vault):
    out = vault.unmask_text("通知用户 j***n 尽快修改密码", m.unresolved_mark("zh"))
    assert out == "通知用户 j***n [未还原] 尽快修改密码"
    assert "j.chen" not in out
    assert vault.unmask_text("notify j***n now", m.unresolved_mark("en")) == "notify j***n [unresolved] now"


def test_numbered_placeholders_still_restore(vault):
    assert vault.unmask_text("j.***n#1 and J.***N#1 and m.***g#1", "[未还原]") == "j.chen and j.chen and m.zhang"


def test_a_number_this_run_never_gave_is_flagged(vault):
    assert vault.unmask_text("j.***n#7 ran it", "[unresolved]") == "j.***n [unresolved] ran it"


def test_flags_are_not_doubled_when_unmasked_twice(vault):
    once = vault.unmask_text("用户 j***n 登录", "[未还原]")
    assert vault.unmask_text(once, "[未还原]") == once


def test_unrelated_shapes_and_wildcards_are_left_alone(vault):
    # no value of this run has that shape (a KB fact from another run), a one-star wildcard
    assert vault.unmask_text("z***q 与 user=a* 无关", "[未还原]") == "z***q 与 user=a* 无关"


def test_without_a_mark_text_is_left_as_written(vault):
    assert vault.unmask_text("通知用户 j***n") == "通知用户 j***n"


def test_spl_never_gets_the_flag_and_is_refused(vault):
    out = vault.unmask_obj({"recommendation": "通知用户 j***n", "spl": "search user=j***n",
                            "hunting_query": 'search user="j***n" OR user=j.***n#1'}, "[未还原]")
    assert out["recommendation"] == "通知用户 j***n [未还原]"
    assert out["spl"] == "search user=j***n"
    assert out["hunting_query"] == 'search user="j***n" OR user="j.chen"'
    assert vault.unresolved(out["spl"]) == ["j***n"]


def test_the_rc5_triage_recommendation(vault):
    """The exact rc5 string, as the triage handler restores it (zh)."""
    rec = ('通知用户 j***n 尽快修改密码，该告警为密码过期正常行为，可在 Splunk notable event 中将 '
           'src="10.10.22.41" dest=WS-HR-02 加入 FP lookup')
    out = vault.unmask_obj({"clusters": [{"recommendation": rec}]}, m.unresolved_mark("zh"))
    assert out["clusters"][0]["recommendation"].startswith("通知用户 j***n [未还原] 尽快修改密码")
    assert "j.chen" not in str(out) and "m.zhang" not in str(out)


def test_spl_looking_text_under_a_non_spl_key_is_flagged_by_design(vault):
    """A copied `next_steps` query with the flag fails loudly; unflagged, `j***n`
    would run as a wildcard over real names."""
    out = vault.unmask_obj({"next_steps": ["search index=auth user=j***n | stats count"]}, "[unresolved]")
    assert out["next_steps"] == ["search index=auth user=j***n [unresolved] | stats count"]


def test_note_examples_can_never_be_minted():
    """The placeholder note's examples use #0; Vault.token counts from 1, so a
    model copying an example gets an unresolved placeholder, never a value."""
    import re
    examples = re.findall(r"[^\s、，（）\"=]+#\d+", m.PLACEHOLDER_NOTE)
    assert examples and all(e.endswith("#0") for e in examples), examples
    v = m.begin_vault("cloud")
    try:
        for real in ("192.0.2.5", "xyzx", "x.yzx", "x@example.com", "192.0.2.9"):
            m.mask_text(real if "@" in real or real[0].isdigit() else f"user={real}", "cloud")
        assert all(not t.endswith("#0") for t in v._rev), sorted(v._rev)
        for e in examples:
            assert v.unmask_text(e, "[unresolved]").endswith("[unresolved]"), e
    finally:
        m.end_vault()


# rc13: shapes no value of this run has (rc12 zh: `user="x.***n"` for
# j.***n#1, letter changed and number dropped) still act as wildcards.
@pytest.mark.parametrize("spl, left", [
    ('search index=rst_wp | where dest="WS-FIN-07" OR user="x.***n" | head 50', ["x.***n"]),
    ("search user=xy***z", ["xy***z"]),
    ("search user=j**n", ["j**n"]),
    ('search user="x.***n#9"', ["x.***n"]),            # a number this run never gave
    ('search email="***@corp.com"', ["***@corp.com"]),
    ("search email=k***z@corp.com", ["k***z@corp.com"]),
])
def test_invented_user_shape_refused(vault, spl, left):
    assert vault.unresolved(vault.unmask_spl(spl)) == left


@pytest.mark.parametrize("spl", [
    "search index=a user=*admin*", "search index=a user=j*", "search index=a host=web*",
    'search index=a "*cdn-static*"', "search index=a a*b", "search index=a src=10.10.*",
    "search index=*", 'search index=a "*** ALERT ***"', "search index=a user=ab**",
    "search index=a user=**b", 'search index=a user="j.chen"',
])
def test_ordinary_wildcards_still_run(vault, spl):
    assert vault.unresolved(vault.unmask_spl(spl)) == []


@pytest.mark.parametrize("mode, spl, left", [
    ("private", "search src=10.9.x.x", ["10.9.x.x"]),
    ("cloud", 'search src="10.9.3.x"', ["10.9.3.x"]),
    ("cloud", 'search src="10.9.3.x#4"', ["10.9.3.x"]),
])
def test_invented_ip_shape_refused(mode, spl, left):
    v = m.begin_vault(mode)
    try:
        m.mask_doc({"src_ip": "10.10.20.7"}, mode)
        assert v.unresolved(v.unmask_spl(spl)) == left
        assert v.unresolved(v.unmask_spl("search src=10.10.* dest=10.9.3.4")) == []
    finally:
        m.end_vault()


@pytest.mark.parametrize("held", [{"src_ip": "10.10.20.7"}, {"user": "j.chen"}, None])
def test_mask_shapes_refused_whatever_the_run_holds(held):
    """rc13 review: told to drop a #number, the model retries `user="j.***n"`;
    in a run holding only IPs (or nothing yet) that must not run either."""
    v = m.begin_vault("private")
    try:
        if held:
            m.mask_doc(held, "private")
        for spl, left in (('search user="j.***n"', ["j.***n"]), ('search user="x.***x"', ["x.***x"]),
                          ('search src="10.9.x.x"', ["10.9.x.x"])):
            assert v.unresolved(v.unmask_spl(spl)) == left
        for spl in ("search user=*admin*", "search user=j*", "search src=10.10.*", "search a*b",
                    'search "*** ALERT ***"'):
            assert v.unresolved(v.unmask_spl(spl)) == []
    finally:
        m.end_vault()



# rc13 review: a NUMBERED placeholder this run never minted dropped to its shape
# in unmask_spl, which unresolved() refuses only for the kinds the run holds.
def test_unminted_numbered_placeholder_refused_whatever_the_run_holds():
    v = m.begin_vault("private")
    try:
        m.mask_doc({"src_ip": "10.10.20.7"}, "private")     # 10.10.x.x#1 only
        assert v.unminted('search user="j.***n#1"') == ['j.***n#1']
        assert v.unminted('search user="x.***x#0"') == ['x.***x#0']   # the refusal's own example
        assert v.unminted("search src=10.10.x.x#2") == ["10.10.x.x#2"]
        assert v.unminted("search src=10.10.x.x#1") == []
    finally:
        m.end_vault()
    v = m.begin_vault("cloud")                                # empty vault
    try:
        assert v.unminted("search user=j***n#1") == ["j***n#1"]
        assert v.unminted('search index=a msg="box#1" host=ax#2 user=j*') == []
    finally:
        m.end_vault()


def test_minted_and_mangled_numbered_tokens_still_run(vault):
    assert vault.unminted('search user="j.***n#1" OR user=J.***N#1 OR user=m.***g#1') == []
