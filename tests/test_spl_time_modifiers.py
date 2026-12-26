# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""ISO-8601 earliest=/latest= in agent SPL: Splunk doesn't parse them (0 hits,
run 2026-10-12), so run_spl rewrites them before the guards."""
from copilot_toolguard import bad_time_bound, duplicate_time_bound, is_read_only, splunk_time_modifiers as fix


def test_naive_iso_becomes_splunk_timeformat_in_user_tz():
    assert (fix('search index=wp earliest="2026-10-11T14:00:00" latest=2026-10-11T15:30')
            == "search index=wp earliest=10/11/2026:14:00:00 latest=10/11/2026:15:30:00")
    assert fix("index=wp earliest=2026-10-11") == "index=wp earliest=10/11/2026:00:00:00"


def test_offset_iso_becomes_exact_epoch():
    assert fix("index=wp earliest=2026-10-11T14:00:00Z") == "index=wp earliest=1791727200"
    assert fix("index=wp earliest=2026-10-11T22:00:00.123+08:00") == "index=wp earliest=1791727200"
    assert fix('index=wp LATEST="2026-10-11T09:00:00-0500"') == "index=wp LATEST=1791727200"


def test_accepted_forms_and_lookalikes_untouched():
    for s in ("index=wp earliest=-24h@h latest=now", "index=wp earliest=1791727200",
              "index=wp earliest=10/11/2026:14:00:00", 'index=wp my_earliest="2026-10-11T14:00:00"',
              'index=wp | where ts>"2026-10-11T14:00:00"', "index=wp earliest=2026-13-40T14:00:00"):
        assert fix(s) == s


def test_rewrite_keeps_the_search_read_only():
    s = 'search index=wp earliest="2026-10-11T14:00:00Z" | stats count'
    assert is_read_only(fix(s))[0]


def test_only_real_time_modifiers_are_rewritten():
    # every occurrence in search context, incl. subsearch and | search / tstats
    assert (fix('index=wp earliest=2026-10-11T14:00:00Z [search index=wp latest=2026-10-11T14:00:00Z | fields user]'
                ' | search earliest=2026-10-11T14:00:00Z')
            == 'index=wp earliest=1791727200 [search index=wp latest=1791727200 | fields user]'
               ' | search earliest=1791727200')
    assert (fix('| tstats count where index=wp earliest=2026-10-11T14:00:00Z')
            == '| tstats count where index=wp earliest=1791727200')
    # strings and non-search commands keep their text
    for s in ('index=wp | eval note="earliest=2026-10-11T14:00:00Z"',
              'index=wp | where earliest="2026-10-11"',
              'index=wp | eval earliest="2026-10-11T14:00:00"',
              'index=wp msg="see \\"x\\" earliest=2026-10-11"'):
        assert fix(s) == s, s


def test_date_only_mdy_gets_midnight():
    # rc10: Splunk 10.4.1 FATALs on earliest=10/01/2026; 10/01/2026:00:00:00 runs.
    assert (fix("search index=wp earliest=10/01/2026 latest=10/13/2026:11:17:50")
            == "search index=wp earliest=10/01/2026:00:00:00 latest=10/13/2026:11:17:50")
    assert fix('index=wp earliest="1/5/2026" | stats count') == "index=wp earliest=01/05/2026:00:00:00 | stats count"
    assert fix("| tstats count where index=wp latest=10/13/2026") == "| tstats count where index=wp latest=10/13/2026:00:00:00"
    assert is_read_only(fix("index=wp earliest=10/01/2026"))[0]


def test_date_only_mdy_lookalikes_untouched():
    for s in ("index=wp earliest=10/13/2026:11:17:50",                   # full form already
              'index=wp msg="earliest=10/01/2026"',                      # literal
              'index=wp | eval earliest="10/01/2026"',                   # eval
              "index=wp | where earliest=10/01/2026",                    # where
              "index=wp earliest=13/40/2026",                            # not a date
              "index=wp earliest=10/01/20261"):
        assert fix(s) == s, s


def test_duplicate_bound_is_not_second_guessed():
    # Which earliest was meant is the model's call, not ours: each bound is
    # fixed in place, none dropped.
    assert (fix("index=wp earliest=10/12/2026 earliest=10/13/2026:11:17:50")
            == "index=wp earliest=10/12/2026:00:00:00 earliest=10/13/2026:11:17:50")


def test_quoted_date_with_spaced_time_is_joined():
    # 10.4.1: "10/01/2026 00:00:00" is FATAL, 10/01/2026:00:00:00 (quoted or not) runs.
    assert fix('index=wp earliest="10/01/2026 00:00:00" latest=now') == "index=wp earliest=10/01/2026:00:00:00 latest=now"
    assert fix('index=wp earliest="10/01/2026 7:05"') == "index=wp earliest=10/01/2026:07:05:00"
    assert fix('index=wp _index_earliest="10/01/2026:00:00:00"') == "index=wp _index_earliest=10/01/2026:00:00:00"


def test_a_quote_must_close_right_after_the_value():
    # Was: earliest="10/01/2026 00:00:00" -> earliest=10/01/2026:00:00:00 00:00:00" (quote parity broken).
    for s in ('index=wp earliest="2026-10-01 x" latest=now', 'index=wp earliest="10/01/2026 x" latest=now',
              'index=wp earliest="10/01/2026', 'index=wp earliest="2026-10-01'):
        assert fix(s) == s, s


def test_sentence_punctuation_after_the_value():
    assert fix("Run index=wp earliest=10/01/2026.", prose=True) == "Run index=wp earliest=10/01/2026:00:00:00."
    assert fix("index=wp earliest=2026-10-11T14:00:00Z, then") == "index=wp earliest=1791727200, then"
    assert fix("(index=wp earliest=10/01/2026)") == "(index=wp earliest=10/01/2026:00:00:00)"
    assert fix("index=wp earliest=10/01/2026；") == "index=wp earliest=10/01/2026:00:00:00；"
    for s in ("index=wp earliest=10/01/2026.5", "index=wp earliest=2026-10-01.5"):
        assert fix(s) == s, s


def test_two_digit_year_is_left_for_the_prompt():
    # 10.4.1 rejects 10/01/26:00:00:00 too, but which century is a guess: the
    # prompt note asks for a four-digit year instead.
    for s in ("index=wp earliest=10/01/26", "index=wp earliest=10/01/26:00:00:00"):
        assert fix(s) == s, s


def test_duplicate_time_bound_per_clause():
    # 10.4.1: the last value wins silently (0 events), no error.
    assert duplicate_time_bound("index=wp earliest=10/12/2026:00:00:00 earliest=10/13/2026:11:17:50") == "earliest"
    assert duplicate_time_bound("index=wp LATEST=1 latest=2") == "latest"
    assert duplicate_time_bound("index=wp earliest=1 [search index=x earliest=2] earliest=3") == "earliest"
    assert duplicate_time_bound("| tstats count where index=wp earliest=1 earliest=2") == "earliest"
    for s in ("index=wp earliest=1 latest=2", "index=wp _index_earliest=1 earliest=2",
              "index=wp earliest=1 [search index=x earliest=2] | stats count",
              "index=wp earliest=1 | search earliest=2",
              'index=wp earliest=1 msg="earliest=2"', "index=wp earliest=1 | eval earliest=2, earliest=3"):
        assert duplicate_time_bound(s) == "", s


def test_unquoted_date_then_spaced_time_is_joined():
    # Was: earliest=10/01/2026:00:00:00 14:30:00 — midnight plus a stray search term.
    assert (fix("index=wp earliest=10/01/2026 14:30:00 latest=now")
            == "index=wp earliest=10/01/2026:14:30:00 latest=now")
    assert fix("index=wp earliest=10/1/2026 7:05") == "index=wp earliest=10/01/2026:07:05:00"
    assert fix("index=wp earliest=10/01/2026 14 x") == "index=wp earliest=10/01/2026:00:00:00 14 x"


def test_bounds_inside_a_url_or_query_string_untouched():
    for s in ("index=web uri=/a?earliest=10/01/2026&latest=x", "index=web url=https://h/x?earliest=10/01/2026",
              "index=web q=a&latest=2026-10-01T00:00:00Z", "index=web p=earliest=10/01/2026"):
        assert fix(s) == s, s
    assert duplicate_time_bound("index=web uri=/a?earliest=1 earliest=-24h") == ""


def test_or_branches_share_one_time_range():
    # 10.4.1: per-branch bounds give wrong counts (77 vs a true 0) with only a warning.
    assert duplicate_time_bound("(index=wp sourcetype=a earliest=-24h) OR (index=wp sourcetype=b earliest=-1h)") \
        == "earliest"
    assert duplicate_time_bound("index=wp (earliest=-24h OR earliest=-1h)") == "earliest"


def test_base_search_bounds_count_whatever_the_leading_terms():
    # Was: only a first word with = (or search/tstats) made a bound count, so
    # these stayed FATAL / went unrefused.
    assert fix("error earliest=10/01/2026") == "error earliest=10/01/2026:00:00:00"
    assert fix('"failed password" earliest=10/01/2026') == '"failed password" earliest=10/01/2026:00:00:00'
    assert (fix("index=a [| inputlookup x | fields u] earliest=2026-10-01")
            == "index=a [| inputlookup x | fields u] earliest=10/01/2026:00:00:00")  # outer search resumes after ]
    assert duplicate_time_bound("sshd earliest=-1h earliest=-2h") == "earliest"
    assert duplicate_time_bound("(A earliest=-24h) OR (B earliest=-1h)") == "earliest"
    # a snippet led by a non-search command (no pipe written), a literal, eval/where after a pipe
    for s in ('where earliest="10/01/2026"', "eval earliest=10/01/2026", "rex field=x earliest=10/01/2026",
              '[inputlookup x earliest=10/01/2026]', 'error msg="earliest=10/01/2026"',
              "error | eval earliest=10/01/2026", "error | where latest=2026-10-01"):
        assert fix(s) == s, s
    assert duplicate_time_bound("error | eval earliest=1, earliest=2") == ""


def test_impossible_time_is_left_to_fail_loudly():
    # Splunk rejects it as written; midnight + a stray "25:00" would search the wrong window silently.
    for s in ("index=wp earliest=10/01/2026 25:00", "index=wp earliest=10/01/2026:24:61"):
        assert fix(s) == s, s


def test_time_after_more_whitespace():
    assert fix("index=wp earliest=10/01/2026  14:30") == "index=wp earliest=10/01/2026:14:30:00"
    assert fix("index=wp earliest=10/01/2026\t14:30") == "index=wp earliest=10/01/2026:14:30:00"
    # In SPL a newline is whitespace: the time belongs to the bound.
    assert fix("index=wp earliest=10/01/2026\n14:30") == "index=wp earliest=10/01/2026:14:30:00"
    # In prose the next line is other text: date gets midnight, that line stays as written.
    assert (fix("SPL: index=wp earliest=10/01/2026\n14:30 is the login", prose=True)
            == "SPL: index=wp earliest=10/01/2026:00:00:00\n14:30 is the login")
    assert fix("SPL: index=wp earliest=10/01/2026 \t14:30", prose=True) == "SPL: index=wp earliest=10/01/2026:14:30:00"


_SUFFIXED = ("earliest=10/01/2026 14:30:00.000", "earliest=10/01/2026 14:30:00Z", "earliest=10/01/2026 2:30 PM",
             "earliest=10/01/2026 14:30 +0800", "earliest=2026-10-01 2:30 PM", "earliest=2026-10-01 14:30 +0800")


def test_time_with_a_suffix_is_left_to_fail_loudly():
    # Was: midnight / the wrong hour plus a stray "14:30:00.000" / "PM" term.
    for s in _SUFFIXED:
        assert fix(f"index=wp {s} | stats count") == f"index=wp {s} | stats count", s
        assert fix(f"SPL: index=wp {s}", prose=True) == f"SPL: index=wp {s}", s


def test_iso_time_after_more_whitespace_or_one_digit_hour():
    assert fix("index=wp earliest=2026-10-01  14:30") == "index=wp earliest=10/01/2026:14:30:00"
    assert fix("index=wp earliest=2026-10-01 2:30") == "index=wp earliest=10/01/2026:02:30:00"
    assert fix("index=wp earliest=2026-10-01\n14:30") == "index=wp earliest=10/01/2026:14:30:00"
    assert (fix("SPL: index=wp earliest=2026-10-01\n14:30 is the login", prose=True)
            == "SPL: index=wp earliest=10/01/2026:00:00:00\n14:30 is the login")


def test_same_range_written_once_outside_the_or_is_fine():
    assert duplicate_time_bound("(A earliest=-24h) OR (B earliest=-24h)") == "earliest"  # still warned on 10.4.1
    assert duplicate_time_bound("(A) OR (B) earliest=-24h") == ""


def test_mcatalog_where_bounds_are_time_modifiers():
    assert (fix("| mcatalog values(metric_name) where index=m earliest=10/01/2026")
            == "| mcatalog values(metric_name) where index=m earliest=10/01/2026:00:00:00")
    assert duplicate_time_bound("| mcatalog values(x) where index=m earliest=-1h earliest=-2h") == "earliest"
    for s in ('xyseries earliest=10/01/2026', 'mvexpand earliest=10/01/2026', '[inputcsv x earliest=10/01/2026]'):
        assert fix(s) == s, s


def test_wildcard_and_hyphenated_terms_are_not_a_time_suffix():
    # Z* / Z-score / AM-PM are search terms: the date before them gets midnight.
    for term in ("Z*", "Z-score", "AM-PM"):
        assert fix(f"index=wp earliest=10/01/2026 {term}") == f"index=wp earliest=10/01/2026:00:00:00 {term}", term
        assert fix(f"index=wp earliest=2026-10-01 {term}") == f"index=wp earliest=10/01/2026:00:00:00 {term}", term
    assert fix("index=wp earliest=10/01/2026 2:30 PM") == "index=wp earliest=10/01/2026 2:30 PM"
    assert fix("SPL: index=wp earliest=10/01/2026 2:30 PM。", prose=True) == "SPL: index=wp earliest=10/01/2026 2:30 PM。"


def test_bad_time_bound_after_the_rewrite():
    for s, want in (("index=wp earliest=2026-10-01 14:30 UTC", ("earliest", "2026-10-01")),
                    ('index=wp latest="2026-10-01 14:30 UTC"', ("latest", '"2026-10-01 14:30 UTC"')),
                    ("index=wp earliest=10/01/2026 2:30 PM", ("earliest", "10/01/2026")),
                    ("index=wp earliest=10/01/2026 25:00", ("earliest", "10/01/2026")),
                    ("error (earliest=10/01/26:00:00:00)", ("earliest", "10/01/26:00:00:00"))):
        assert bad_time_bound(fix(s)) == want, s
    for s in ("index=wp earliest=-24h@h latest=now", "index=wp earliest=0 latest=1791727200.5",
              "index=wp earliest=@d latest=+1d",
              'index=wp earliest="10/01/2026:00:00:00" latest=10/1/2026:1:2:3',
              "index=wp earliest=10/01/2026 Z*", "index=wp earliest=2026-10-01 Z*",
              'index=wp | eval earliest="2026-10-01"', 'index=wp msg="earliest=2026-10-01"',
              "index=wp uri=/a?earliest=2026-10-01"):
        assert bad_time_bound(fix(s)) is None, s


def test_a_clause_with_timeformat_keeps_its_own_format():
    # 10.4.1: both run (849); rewriting them to m/d/Y:H:M:S makes them FATAL.
    for s in ("index=wp timeformat=%Y-%m-%d earliest=2026-10-01",
              "index=wp timeformat=%m/%d/%Y earliest=10/01/2026",
              "(index=wp timeformat=%m/%d/%Y earliest=10/01/2026) OR (index=x)"):
        assert fix(s) == s, s
        assert bad_time_bound(s) is None, s
    assert duplicate_time_bound("index=wp timeformat=%Y-%m-%d earliest=2026-10-01 earliest=2026-10-02") == "earliest"
    # only that clause: a subsearch's timeformat or a quoted one doesn't count
    assert (fix("index=wp earliest=10/01/2026 [search index=x timeformat=%Y x]")
            == "index=wp earliest=10/01/2026:00:00:00 [search index=x timeformat=%Y x]")
    assert fix('index=wp msg="timeformat=%Y" earliest=2026-10-01') == 'index=wp msg="timeformat=%Y" earliest=10/01/2026:00:00:00'


def test_unknown_time_suffixes_are_left_and_refused():
    for s in ("earliest=10/01/2026 GMT+8", "earliest=10/01/2026 UTC+8", "earliest=10/01/2026 GMT-08",
              "earliest=10/01/2026 UTC-08:00", "earliest=10/01/2026 -0800x", "earliest=2026-10-01 noon",
              "earliest=10/01/2026 midnight", "earliest=10/01/2026 14.30"):
        assert fix(f"index=wp {s}") == f"index=wp {s}", s
        assert fix(f"SPL: index=wp {s}", prose=True) == f"SPL: index=wp {s}", s
        assert bad_time_bound(fix(f"index=wp {s}")) is not None, s


def test_real_time_bounds_are_refused():
    # 10.4.1 oneshot: FATAL "Invalid value rt-5m".
    for v in ("rt", "rt-5m", "rtnow", "RT-1h@h"):
        assert bad_time_bound(f"index=wp earliest={v}") == ("earliest", v), v


def test_macro_and_token_values_are_quoted_whole():
    assert (bad_time_bound('index=wp earliest=`relative_time(now(),"-1d")` latest=now')
            == ("earliest", '`relative_time(now(),"-1d")`'))
    assert bad_time_bound("index=wp earliest=$tok_earliest$") == ("earliest", "$tok_earliest$")


def test_bounds_inside_an_spl_comment_are_ignored():
    s = "index=wp ``` was earliest=2026-10-01 earliest=x ``` earliest=-1h"
    assert fix(s) == s and bad_time_bound(s) is None and duplicate_time_bound(s) == ""
    assert duplicate_time_bound("index=wp ``` earliest=-2h ``` earliest=-1h earliest=-3h") == "earliest"


def test_ip_and_relative_terms_after_a_date_are_not_a_time_suffix():
    # Round-7 regression: \d{1,2}\.\d{2} took an IP, [+-]\d{2,4} took -24h@h / +44x.
    for term in ("10.20.30.40", "-24h@h", "+44x"):
        for date in ("10/01/2026", "2026-10-01"):
            out = fix(f"index=fw earliest={date} {term}")
            assert out == f"index=fw earliest=10/01/2026:00:00:00 {term}", (date, term)
            assert bad_time_bound(out) is None
    # still taken as a time suffix: left as written, then refused
    for term in ("14.30", "-08", "+0800", "-0800x"):
        s = f"index=fw earliest=10/01/2026 {term}"
        assert fix(s) == s and bad_time_bound(s) == ("earliest", "10/01/2026"), term


def test_pipes_and_quotes_inside_an_spl_comment_are_skipped():
    assert duplicate_time_bound("index=a earliest=-24h ```| stats count``` earliest=-1h") == "earliest"
    assert duplicate_time_bound('index=a earliest=-24h ```it"s odd``` earliest=-1h') == "earliest"
    assert (fix("index=a ```old: | head 5``` earliest=10/01/2026")
            == "index=a ```old: | head 5``` earliest=10/01/2026:00:00:00")
    assert bad_time_bound("index=a ```old: | head 5``` earliest=10/01/2026") == ("earliest", "10/01/2026")


def test_unclosed_spl_comment_is_left_as_written():
    # 10.4.1: "Missing comment closing tickmarks" — fails loudly as written.
    s = "index=a ```old earliest=10/01/2026"
    assert fix(s) == s and bad_time_bound(s) is None and duplicate_time_bound(s) == ""


def test_now_call_is_an_accepted_bound():
    # 10.4.1: latest=now() runs (849), as does earliest=0. Not a regression test:
    # _BOUND_VALUE stops at "(", so this guards a future change to the capture.
    assert bad_time_bound("index=a earliest=0 latest=now()") is None


def test_empty_absolute_window():
    from copilot_toolguard import empty_time_window as empty
    # rc10 shape: date-only both sides -> midnight..midnight, 0 events, no error.
    assert empty(fix("index=x earliest=10/12/2026 latest=10/12/2026")) == ("10/12/2026:00:00:00", "10/12/2026:00:00:00")
    assert empty("index=x earliest=10/13/2026:00:00:00 latest=10/12/2026:23:59:59") is not None
    assert empty("index=x earliest=1791727200 latest=1791727100") == ("1791727200", "1791727100")
    assert empty('index=x earliest="10/12/2026:10:00:00" latest=10/12/2026:09:00:00') is not None
    for s in ("index=x earliest=10/12/2026:00:00:00 latest=10/13/2026:00:00:00",
              "index=x earliest=10/12/2026:00:00:00 latest=10/12/2026:23:59:59",
              "index=x earliest=1791727100 latest=1791727200",
              "index=x earliest=1791727200 latest=10/01/2026:00:00:00",     # epoch vs m/d/Y: zone unknown, skipped
              "index=x earliest=-24h latest=now",
              "index=x earliest=10/12/2026:00:00:00 [search index=y latest=10/11/2026:00:00:00]",  # other clause
              "index=x _index_earliest=1791727200 latest=1791727100",
              "index=x timeformat=%s earliest=5 latest=4"):
        assert empty(s) is None, s


def test_empty_relative_window():
    import datetime as dt
    from copilot_toolguard import empty_time_window as empty
    now = dt.datetime(2026, 10, 13, 12, tzinfo=dt.timezone.utc).timestamp()
    for e, lt in (("-1h", "-2h"), ("-60m", "-1h"), ("-30min", "-1hr"), ("-10sec", "-20s"),
                  ("-1hour", "-2hours"), ("-1d", "-2d"), ("-7d@d", "-9d"), ("@d", "@d"),
                  ("@d", "-1d@d"), ("-1d@d+3h", "-1d@d"), ("now", "-1h"), ("now", "now"),
                  ("+1h", "now"), ("-1w", "-2w"), ("@w0", "-1w@w0"), ("@w1", "-2w"),
                  ("-1mon", "-2mon"), ("@mon", "-1mon@mon"), ("-1q", "-2q"), ("@y", "-1y@y"),
                  ("-1y", "-2yrs"), ("-h", "-2h"),
                  ("-1h", "01/01/2020:00:00:00"), ("01/01/2030:00:00:00", "now"),
                  ("-1h", "1577836800"), ('"-1h"', "-2h")):
        s = f"index=x earliest={e} latest={lt}"
        assert empty(s, now=now) == (e, lt), s
    assert empty("index=x earliest=now latest=now()", now=now) == ("now", "now")
    for s in ("index=x earliest=-2h latest=-1h",
              "index=x earliest=-24h latest=now",
              "index=x earliest=-24h latest=now()",
              "index=x earliest=-1d@d latest=@d",
              "index=x earliest=-1h latest=01/01/2030:00:00:00",       # absolute future latest
              "index=x earliest=-1h latest=1893456000",
              "index=x earliest=-7d@d latest=-8d",      # empty, but within an hour of DST near midnight
              "index=x earliest=-1d latest=-24h",       # equal unless DST moves the day
              "index=x earliest=-1h latest=10/13/2026:11:30:00",     # depends on the user's zone
              "index=x earliest=-1d-2h latest=-3d",     # chained offsets: not judged
              "index=x earliest=-1H latest=-2H",        # not a unit we read
              "index=x earliest=-1h",
              "index=x earliest=-1h [search index=y latest=-2h]"):
        assert empty(s, now=now) is None, s
    # Mar 31 minus a month has no answer we know: not judged.
    mar31 = dt.datetime(2026, 3, 31, 12, tzinfo=dt.timezone.utc).timestamp()
    assert empty("index=x earliest=-1mon latest=-2mon", now=mar31) is None


def test_short_signed_numbers_and_dotted_times():
    # -100 is a term (offsets are 2 or 4 digits): the date gets midnight.
    assert fix("index=fw earliest=10/01/2026 -100 bytes") == "index=fw earliest=10/01/2026:00:00:00 -100 bytes"
    # Deliberate: a lone 10.20 / 4.20 may be a time, so it is left and refused.
    for term in ("10.20", "4.20"):
        s = f"index=fw earliest=10/01/2026 {term}"
        assert fix(s) == s and bad_time_bound(s) == ("earliest", "10/01/2026"), term


def test_bound_inside_an_or_operand():
    from copilot_toolguard import or_branch_time_bound as branch
    # 10.4.1: a bound inside an OR operand is ignored, even alone (490 = all
    # cisco:asa rows, true -1h count 0); one per branch returned everything (571).
    for s, key in (("index=rst_wp (sourcetype=cisco:asa earliest=-1h) OR (sourcetype=proxy:web)", "earliest"),
                   ("(A earliest=-24h latest=now) OR (B)", "earliest"),
                   ("(a earliest=10/12/2026:00:00:00) OR (b latest=10/12/2026:00:00:00)", "earliest"),
                   ("(a earliest=-24h) OR (b latest=now)", "earliest"),
                   ("(A) OR (B _index_latest=-1h)", "_index_latest"),       # its own range, same rule
                   ("x OR ((y earliest=-1h))", "earliest"),                 # nested in an operand
                   ("((A latest=-1h) OR B) earliest=-2h", "latest"),
                   ("(A)OR(B earliest=-1h)", "earliest"),
                   ("index=a [search (b earliest=-1h) OR (c)]", "earliest"),
                   # 10.4.1: NOT (… earliest=-1h) dropped every proxy row: ignored like an OR operand
                   ("index=rst_wp NOT (sourcetype=proxy:web earliest=-1h)", "earliest"),
                   ("x OR NOT (y earliest=-1h)", "earliest"), ("NOT ((a) earliest=-1h)", "earliest"),
                   ("NOT (x (y latest=now))", "latest"),
                   ("(A earliest=-1h) ```c``` OR (B)", "earliest"),            # a comment doesn't hide the OR
                   ("(A) OR ```c``` (B earliest=-1h)", "earliest")):
        assert branch(s) == key, s
    for s in ("index=a (earliest=-24h) (latest=now) (a OR b)",          # AND'd groups: measured to work
              "index=a ((a OR b) earliest=-1h) latest=now",             # the OR is nested, the bound's group isn't an operand
              "| tstats count where (index=a OR index=b) AND (earliest=-24h) AND (latest=now) by host",
              "index=a (state=OR earliest=-1h)", "index=a (state=OR) (earliest=-1h)",  # a value, not the operator
              "(A earliest=-1h) or (B)",                                # lower-case or is a term
              "(host=x OR host=y) earliest=-1h latest=now", "earliest=-1h (src OR dest) latest=now",
              "(earliest=-1h latest=now) (user=a OR user=b)", "index=a NOT (x OR y) earliest=-1h",
              "index=a | search (a OR b) latest=now", "index=a ((a OR b) AND c) earliest=-1h",
              'index=a msg="(x" earliest=-1h', 'index=a "(A earliest=-1h) OR (B)"',
              "index=a src IN (1,2) earliest=-1h", "| tstats count where index=a (x OR y) earliest=-1h",
              "index=a [search (b) OR (c)] earliest=-1h", "index=a ```(x earliest=-1h) OR (y)``` earliest=-2h",
              "(A) OR (B) earliest=-24h latest=now",
              "index=a state = OR (earliest=-24h)", "index=a (earliest=-24h) state= OR",  # OR as a value
              "index=a NOT x (earliest=-1h)", "index=a NOT=1 (earliest=-1h)"):
        assert branch(s) == "", s
    # 10.4.1: a bare top-level OR keeps the bound for the whole search (0 rows for -1h, correct).
    for s in ("index=rst_wp sourcetype=cisco:asa OR sourcetype=proxy:web earliest=-1h",
              "earliest=-1h sourcetype=cisco:asa OR sourcetype=proxy:web",
              "sourcetype=cisco:asa earliest=-1h OR sourcetype=proxy:web"):
        assert branch(s) == "", s


def test_not_groups_wrap_their_bounds():
    from copilot_toolguard import or_branch_time_bound as branch
    for s in ("NOT (x earliest=-1h)", "NOT(x earliest=-1h)", "NOT ((x earliest=-1h) y)",
              "NOT (x (latest=now))", "host=y OR NOT (x earliest=-1h)"):
        assert branch(s), s
    for s in ("(x earliest=-1h) NOT (y)",          # NOT follows the group, doesn't wrap it
              "not (x earliest=-1h)",              # lower-case not is a term
              "NOT (x OR y) earliest=-1h",
              # 10.4.1: bare NOT keeps the bound global (0 rows for -1h, correct)
              "NOT sourcetype=x earliest=-1h", "index=rst_wp NOT sourcetype=proxy:web earliest=-1h",
              "A OR B earliest=-1h", "earliest=-1h A OR B", "A earliest=-1h OR B"):
        assert branch(s) == "", s
