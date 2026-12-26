# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""A model abbreviating two placeholders of one /24 (esv explain: `10.10.20.x#1/x#2`)
gets both restored; a continuation with no value of this run behind it is
flagged, never read as some other value."""
from __future__ import annotations

import pytest

import copilot_masking as m

EN = "[unresolved]"


def _vault(mode, ips):
    v = m.begin_vault(mode)
    for ip in ips:
        m.mask_doc({"src_ip": ip}, mode)
    return v


@pytest.fixture
def cloud():
    v = _vault("cloud", ["10.10.20.57", "10.10.20.99", "10.10.30.5"])
    assert v.mask_known("10.10.20.57 10.10.20.99") == "10.10.20.x#1 10.10.20.x#2"
    yield v
    m.end_vault()


@pytest.fixture
def private():
    v = _vault("private", ["10.10.20.57", "10.10.30.99"])
    assert v.mask_known("10.10.20.57 10.10.30.99") == "10.10.x.x#1 10.10.x.x#2"
    yield v
    m.end_vault()


@pytest.mark.parametrize("text, want", [
    ("Both internal (10.10.20.x#1/x#2) hosts", "Both internal (10.10.20.57/10.10.20.99) hosts"),
    ("10.10.20.x#1/#2.", "10.10.20.57/10.10.20.99."),
    ("10.10.20.x#1、#2 均为内网", "10.10.20.57、10.10.20.99 均为内网"),
    ("10.10.20.x#1, x#2", "10.10.20.57, 10.10.20.99"),
    ("10.10.20.x#1 and x#2", "10.10.20.57 and 10.10.20.99"),
    ("10.10.20.x#1和x#2", "10.10.20.57和10.10.20.99"),
    ("10.10.20.x#2/x#1", "10.10.20.99/10.10.20.57"),
])
def test_cloud_shorthand_restored(cloud, text, want):
    assert cloud.unmask_text(text, EN) == want


@pytest.mark.parametrize("text, want", [
    ("10.10.x.x#1/x.x#2", "10.10.20.57/10.10.30.99"),
    ("10.10.x.x#1/x#2", "10.10.20.57/10.10.30.99"),
    ("10.10.x.x#1/#2", "10.10.20.57/10.10.30.99"),
])
def test_private_shorthand_restored(private, text, want):
    assert private.unmask_text(text, "[未还原]") == want


def test_no_vault_match_is_flagged_never_guessed(cloud):
    assert cloud.unmask_text("10.10.20.x#1/x#7 seen", EN) == "10.10.20.57/x#7 [unresolved] seen"
    assert cloud.unmask_text("10.10.20.x#1/x#7 seen") == "10.10.20.57/x#7 seen"
    # flag not doubled when unmasked twice
    once = cloud.unmask_text("10.10.20.x#1/x#7", EN)
    assert cloud.unmask_text(once, EN) == once


def test_different_prefix_is_not_restored(cloud):
    # 10.10.30.x#1 exists, but the shorthand refers to 10.10.20.x#3, which does not
    assert cloud.unmask_text("10.10.20.x#1/x#3", EN) == "10.10.20.57/x#3 [unresolved]"
    # a cloud shape can't be continued with the private `x.x` form
    assert cloud.unmask_text("10.10.20.x#1/x.x#2", EN) == "10.10.20.57/x.x#2 [unresolved]"


def test_cidr_and_list_numbers_untouched(cloud):
    assert cloud.unmask_text("10.10.20.x#1/24 range", EN) == "10.10.20.57/24 range"
    assert cloud.unmask_text("host 10.10.20.x#1, #2 step", EN) == "host 10.10.20.57, #2 step"


def test_number_boundaries(cloud):
    # `#12` is not `#1` + `2`; an unminted #12 is not restored as #1
    assert cloud.unmask_text("10.10.20.x#1/x#12", EN) == "10.10.20.57/x#12 [unresolved]"
    assert "10.10.20.57" not in cloud.unmask_text("10.10.20.x#12/x#2", EN).split("/")[0]


def test_unmask_obj_reaches_shorthand(cloud):
    out = cloud.unmask_obj({"summary": "pair 10.10.20.x#1/x#2", "spl": "search src=10.10.20.x#1"}, EN)
    assert out["summary"] == "pair 10.10.20.57/10.10.20.99"


@pytest.mark.parametrize("text, want", [
    ("10.10.20.x#1，x#2 均为内网", "10.10.20.57，10.10.20.99 均为内网"),
    ("10.10.20.x#1；x#2", "10.10.20.57；10.10.20.99"),
    ("10.10.20.x#1 /x#2", "10.10.20.57 /10.10.20.99"),
    ("10.10.20.x#1/ x#2", "10.10.20.57/ 10.10.20.99"),
    ("10.10.20.x#1 / #2", "10.10.20.57 / 10.10.20.99"),
    ("10.10.20.x#1 OR x#2", "10.10.20.57 OR 10.10.20.99"),
    ("10.10.20.x#1 And x#2", "10.10.20.57 And 10.10.20.99"),
    ("10.10.20.x#1:445/x#2", "10.10.20.57:445/10.10.20.99"),
    ("10.10.20.x#1:445/x#2:3389 open", "10.10.20.57:445/10.10.20.99:3389 open"),
])
def test_more_separators_and_ports(cloud, text, want):
    assert cloud.unmask_text(text, EN) == want


def test_fullwidth_comma_still_needs_the_x(cloud):
    assert cloud.unmask_text("10.10.20.x#1，#2", EN) == "10.10.20.57，#2"


@pytest.mark.parametrize("spl", [
    'search src="10.10.20.x#1/x#2"',
    "search src=10.10.20.x#1/x#2",
    "search src=10.10.20.x#1 OR x#2",
    'search src="10.10.20.x#1:445/x#2"',
    'search src="10.10.20.x#1/#2"',
])
def test_spl_shorthand_is_refused_not_rewritten(cloud, spl):
    run = cloud.unmask_spl(spl)
    assert "10.10.20.99" not in run          # never rewritten
    assert cloud.unresolved(run)             # run_spl refuses it


@pytest.mark.parametrize("spl", [
    'search src="10.10.20.x#1" OR src="10.10.20.x#2"',
    "search src=10.10.20.x#1/24",
    'search src_ip="10.10.20.57" dest="10.10.30.5"',
])
def test_well_formed_spl_not_refused(cloud, spl):
    assert cloud.unresolved(cloud.unmask_spl(spl)) == []


def test_separators_do_not_cross_lines(cloud):
    assert cloud.unmask_text("10.10.20.x#1,\n\nx#2 next", EN) == "10.10.20.57,\n\nx#2 next"


def test_stray_continuation_in_spl_is_refused(cloud):
    run = cloud.unmask_spl("search src=10.10.20.x#1 OR src=x#2")
    assert run == 'search src="10.10.20.57" OR src=x#2' and cloud.unresolved(run) == ["x#2"]
    # a private-form shape this cloud run never minted matches nothing: refused too (rc13)
    assert cloud.unresolved(cloud.unmask_spl("search src=10.10.x.x#1 OR src=x.x#2")) == ["10.10.x.x", "x.x#2"]


@pytest.mark.parametrize("spl", [
    "search src=10.1.2.3, #1",
    "search src=10.1.2.3 OR #1",
    r'search index=a | rex "(?<x>\d+)#1"',
    'search index=a msg="box#1" host=ax#2 tag=x#2b',
    'search index=a url="http://h/x.y#2"',
])
def test_legitimate_spl_not_refused(cloud, spl):
    assert cloud.unresolved(spl) == []


def test_stray_x_only_refused_when_the_run_has_ip_tokens():
    v = m.begin_vault("cloud")
    try:
        m.mask_doc({"user": "j.chen"}, "cloud")
        assert v.unresolved("search tag=x#2") == []
    finally:
        m.end_vault()
