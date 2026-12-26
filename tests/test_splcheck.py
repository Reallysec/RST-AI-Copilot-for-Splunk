# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Advice SPL syntax check (2.0.17): snippets the analyst would copy out of
triage / investigation advice go to splunkd's parser; rejected ones are marked
next to their item, and any failure to ask marks nothing."""
from __future__ import annotations

import os
import sys
import types

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_ROOT, "bin"))

import copilot_splcheck as sc  # noqa: E402
from copilot_toolguard import advice_spl  # noqa: E402

BAD_LOOKUP = "| lookup asset_list ip as src_ip where category=scanner"
BAD_INPUT = "| inputlookup append=t addnew=t your_proxy_blacklist | OUTPUT domain=cdn-static-update.com action=block"
GOOD = "index=fw src_ip=10.0.0.5 | stats count by dest_port"


def _parser(bad, calls=None):
    def parse(sk, spl, user=None, timeout=None):
        if calls is not None:
            calls.append(spl)
        return next((f"Error: {b}" for b in bad if b in spl), None)
    return parse


def _spl(text):
    return [s for s, _ in advice_spl(text)]


def test_advice_spl_backticks():
    text = f"先查 `{GOOD}`，再 `{BAD_LOOKUP}`；看 `src_ip` 字段。"
    assert advice_spl(text) == [(GOOD, False), (BAD_LOOKUP, False)]
    assert advice_spl(None) == []


def test_advice_spl_prose_runs():
    # rc11 real shapes (wp scan_spl.py selftest)
    assert advice_spl("在 Splunk 中检索: index=main host=DC01 | search src=1.2.3.4，确认") == \
        [("index=main host=DC01 | search src=1.2.3.4", True)]
    assert _spl("Run `index=rst_wp x=1` to check. Add `WS-HR-02` to the lookup.") == ["index=rst_wp x=1"]
    assert _spl('Block it: | inputlookup a | OUTPUT d="x. Y" b=1. Then tell IT.') == \
        ['| inputlookup a | OUTPUT d="x. Y" b=1']
    assert _spl("SPL → index=proxy dest=x.com | head 5 then block it") == ["index=proxy dest=x.com | head 5"]
    assert _spl("Block the scanner and notify the owner.") == []


# rc11 advice as shipped (triage zh clusters[0] / [4], investigate en
# recommended_actions[3]): no backticks, no "SPL" label.
RC11_ZH_0 = ("立即在 Splunk 中搜索 WS-FIN-07 上 j.chen 的后续进程行为: index=main (sourcetype=sysmon OR "
             "sourcetype=wineventlog) host=WS-FIN-07 user=j.chen earliest=10/13/2026:12:03:00 "
             "latest=10/13/2026:12:15:00 | reverse，同时在防火墙/代理日志中检索 cdn-static-update.com "
             "或该 IP 对该域的 DNS 请求，确认识别脚本内容并确认是否已横向扩散")
RC11_ZH_4 = ("在 Splunk 中确认 91.240.118.66 是否为公司已知扫描器或已加白 IP: | lookup asset_list ip as src_ip "
             "where category=scanner，若确认为外部扫描器则加白处理；若不是则在防火墙上确认是否需要永久封禁，"
             "该 IP 同时出现在 c2 的暴力破解中需重点关注")
RC11_EN_3 = ("Block cdn-static-update.com at the proxy immediately: | inputlookup append=t addnew=t "
             "your_proxy_blacklist | OUTPUT domain=cdn-static-update.com action=block")
# valid prose SPL from the same runs: must not be marked
RC11_OK = [
    "在 Splunk 中检索 m.zhang 近 30 天登录失败趋势: index=main host=WS-HR-02 earliest=-30d latest=now "
    "user=m.zhang | stats count by _time，若大量密码过期失败为偶发性事件则属于正常用户行为，无需进一步处置",
    "Splunk: Search proxy for any other hosts downloading from cdn-static-update.com: | search index=* "
    "\"cdn-static-update.com\" earliest=1791806581 latest=1791900181",
    "Isolate WS-FIN-07 from the network, then reset j.chen's password.",
]


def test_rc11_prose_snippets():
    assert _spl(RC11_ZH_0) == ["index=main (sourcetype=sysmon OR sourcetype=wineventlog) host=WS-FIN-07 user=j.chen "
                               "earliest=10/13/2026:12:03:00 latest=10/13/2026:12:15:00 | reverse"]
    assert _spl(RC11_ZH_4) == [BAD_LOOKUP]
    assert _spl(RC11_EN_3) == [BAD_INPUT]
    # splunkd 10.4.1 parse_only=f verdicts (lead, live): lookup / OUTPUT rejected, the rest parse
    parse = _parser(["lookup asset_list", "OUTPUT"])
    clusters = [{"recommendation": s} for s in [RC11_ZH_0, RC11_ZH_4, RC11_EN_3, *RC11_OK]]
    sc.mark_clusters(clusters, "sk", "admin", parse=parse)
    assert [bool(c.get("spl_check")) for c in clusters] == [False, True, True, False, False, False]


# 2.0.17 ES en triage (attempt 2) clusters[0]: the closing quote was kept,
# `latest=now'` failed to parse and 5 of 9 items were marked.
ES_EN_QUOTED = ("Isolate WS-FIN-07 immediately; use SPL 'index=* host=\"WS-FIN-07\" earliest=-1h latest=now' "
                "to find all child processes spawned by the PowerShell DownloadString call")


def test_prose_spl_in_quotes_ends_at_the_closing_quote():
    spl = 'index=* host="WS-FIN-07" earliest=-1h latest=now'
    assert _spl(ES_EN_QUOTED) == [spl]
    for o, c in (("'", "'"), ('"', '"'), ("‘", "’"), ("’", "’"), ("“", "”"),
                 ("「", "」"), ("『", "』")):
        assert _spl(f"Run {o}{spl}{c} to find it.") == [spl], o
        assert _spl(f"Run {o}{spl}{c}.") == [spl], o
    # straight quotes inside the SPL that open a value don't close the run
    assert _spl("Run 'index=a | eval f='x y'+1 | stats count by f' now") == ["index=a | eval f='x y'+1 | stats count by f"]
    assert _spl("Run \"index=a msg=\"x. Y\" | head 5\" now") == ['index=a msg="x. Y" | head 5']
    assert _spl("Run 'index=a host=\"o'neil\" | head 5' now") == ['index=a host="o\'neil" | head 5']
    # the closing quote can be followed by CJK / full-width punctuation, an em dash, `**` or `>`
    assert _spl("执行 'index=a host=b'，确认是否有异常") == ["index=a host=b"]
    assert _spl('执行 "index=a host=b"，确认') == ["index=a host=b"]
    assert _spl("执行「index=a host=b」确认") == ["index=a host=b"]
    assert _spl("Run 'index=a host=b'— then escalate") == ["index=a host=b"]
    assert _spl("Run **'index=a host=b'** to see") == ["index=a host=b"]
    assert _spl("Search 'index=a host=b'>") == ["index=a host=b"]
    assert _spl("Run 'index=a user='*' | head' now") == ["index=a user='*' | head"]
    # a quote after `=` opens a value; escaped quotes, rex classes and apostrophes don't count
    assert _spl('Run "index=a | search msg=" failed" | head. Then check "x" now') == ['index=a | search msg=" failed" | head']
    assert _spl("Run 'index=a | eval f=' ' | head' now") == ["index=a | eval f=' ' | head"]
    assert _spl('Run "index=a | rex "(?<u>[^"]+)" | head" now') == ['index=a | rex "(?<u>[^"]+)" | head']
    assert _spl('Run "index=a msg=\\"x y\\" | head" now') == ['index=a msg=\\"x y\\" | head']
    assert _spl("Run \"index=a host=o'neil msg=it's | head\" now") == ["index=a host=o'neil msg=it's | head"]
    assert _spl("Run 'index=a user=o'neil' now") == ["index=a user=o'neil"]
    # CJK on either side of a quote is not an apostrophe
    assert _spl("在 Splunk 里运行'index=a host=b'确认是否异常") == ["index=a host=b"]
    assert _spl("运行'index=a dest_port=443'确认") == ["index=a dest_port=443"]
    # no closing quote: the old end rules
    assert _spl("Run 'index=a host=b. Then escalate.") == ["index=a host=b"]
    # the quote must sit right before the run
    assert _spl("Run it' index=a host=b' to see it") == ["index=a host=b'"]
    parse = _parser(["now'"])
    clusters = [{"recommendation": ES_EN_QUOTED}]
    sc.mark_clusters(clusters, "sk", "admin", parse=parse)
    assert "spl_check" not in clusters[0]


def test_marks_only_rejected_snippets():
    clusters = [{"recommendation": f"Check `{GOOD}`"},
                {"recommendation": f"Enrich: `{BAD_LOOKUP}` then `{BAD_INPUT}`"},
                {"recommendation": ""}]
    sc.mark_clusters(clusters, "sk", "alice", parse=_parser(["lookup asset_list", "OUTPUT"]))
    assert "spl_check" not in clusters[0] and "spl_check" not in clusters[2]
    assert [e["spl"] for e in clusters[1]["spl_check"]] == [BAD_LOOKUP, BAD_INPUT]
    assert clusters[1]["spl_check"][0]["error"] == "Error: lookup asset_list"


def test_investigation_marks_by_item_index():
    result = {"recommended_actions": ["Isolate the host", f"Run `{BAD_LOOKUP}`", f"`{GOOD}`"]}
    sc.mark_actions(result, "sk", parse=_parser(["lookup asset_list"]))
    assert list(result["spl_check"]) == ["1"]
    clean = {"recommended_actions": [f"`{GOOD}`"]}
    sc.mark_actions(clean, "sk", parse=_parser([]))
    assert "spl_check" not in clean


def test_prose_tail_is_not_an_error():
    # the prose run swallowed trailing words: parses once they're dropped -> no mark
    clusters = [{"recommendation": "Next: index=rst_wp x plain words"},
                {"recommendation": "Next: | inputlookup a | OUTPUT d=1"}]
    sc.mark_clusters(clusters, "sk", parse=_parser(["plain words", "OUTPUT"]))
    assert "spl_check" not in clusters[0]
    assert clusters[1]["spl_check"][0]["spl"] == "| inputlookup a | OUTPUT d=1"


def test_timeout_marks_nothing():
    def parse(sk, spl, user=None, timeout=None):
        raise TimeoutError("timed out")
    clusters = [{"recommendation": f"`{BAD_LOOKUP}`"}]
    sc.mark_clusters(clusters, "sk", parse=parse)
    assert "spl_check" not in clusters[0]


def test_cap_and_dedup(monkeypatch):
    monkeypatch.setattr(sc, "MAX_SNIPPETS", 3)
    calls = []
    texts = [f"`index=a{i} | head 1`" for i in range(6)] + ["`index=a0 | head 1`"]
    sc.check(texts, "sk", _parser([], calls))
    assert len(calls) == 3


def test_budget_bounds_each_call(monkeypatch):
    clock = iter([0.0, 0.0, 0.0, 4.0, 5.8])  # deadline 6 (index list at 0): 3 s, then 2 s, then < MIN_CALL left
    monkeypatch.setattr(sc.time, "monotonic", lambda: next(clock))
    timeouts = []

    def parse(sk, spl, user=None, timeout=None):
        timeouts.append(timeout)
    sc.check(["`index=a | head 1`", "`index=b | head 1`", "`index=c | head 1`"], "sk", parse,
             indexes=lambda sk, user, timeout: timeouts.append(timeout))
    assert timeouts == [3, 3, 2.0]


def test_prose_tail_with_parenthesised_note():
    text = "Export the list: | inputlookup a | fields domain (manual blocklist action needed on proxy/firewall infrastructure)"
    clusters = [{"recommendation": text}]
    sc.mark_clusters(clusters, "sk", parse=_parser(["(manual"]))
    assert "spl_check" not in clusters[0]


def test_full_parse_only_for_known_read_only_commands():
    safe = sc.full_parse_safe
    assert safe("search index=main | lookup asset_list ip as src_ip OUTPUT owner | stats count by owner")
    assert safe("| tstats count where index=main by host")
    for q in ("search index=main ` get_creds` | head 1",          # stray-backtick macro
              "search index=x [search index=y | head 1]",          # subsearch
              "| savedsearch nightly_report", "| from savedsearch:nightly_report",
              "| loadjob savedsearch=admin:search:x", "| datamodel Network_Traffic search",
              "search index=x | map search=\"search index=$src$\"",
              "search index=x | outputlookup bad.csv", "search index=x | collect index=summary",
              "search index=x | sendalert notify", "search index=x | append [search index=y]",
              "| makeresults |​collect index=main",                 # unreadable command after a pipe
              "search index=x | stats-evil count",                        # name read by its prefix
              "search index=x |",
              "| tstats count from datamodel=Network_Traffic by host",   # data model expansion
              "| tstats count from datamodel:Network_Traffic"):
        assert not safe(q), q


def _fake_rest(monkeypatch, reply):
    sent = {}

    def fake(path, **kw):
        sent.update(kw, path=path)
        return reply(kw["postargs"]["q"])
    monkeypatch.setattr(sys.modules["splunk.rest"], "simpleRequest", fake)
    return sent


def test_parse_error_reads_splunkd_reply(monkeypatch):
    def reply(q):
        if "lookup" in q:
            return types.SimpleNamespace(status=400), b'{"messages":[{"type":"FATAL","text":"Error in \'lookup\' command"}]}'
        if "boom" in q:
            return types.SimpleNamespace(status=503), b""
        return types.SimpleNamespace(status=200), b'{"commands":[]}'
    sent = _fake_rest(monkeypatch, reply)
    assert sc.parse_error("sk", GOOD, "a b") is None
    # the Search app, where the UI's search link runs it; parse_only=f resolves
    # lookups / time terms (parse_only=t accepts a missing lookup)
    assert sent["path"] == "/servicesNS/a%20b/search/search/parser"
    assert sent["postargs"] == {"q": "search " + GOOD, "parse_only": "f", "output_mode": "json"}
    assert sc.parse_error("sk", BAD_LOOKUP) == "Error in 'lookup' command"
    assert sent["path"].startswith("/servicesNS/nobody/")
    assert sent["postargs"]["q"] == BAD_LOOKUP  # a leading | needs no `search`
    sc.parse_error("sk", "tstats count where index=main by host")  # backticked, pipe left off
    assert sent["postargs"]["q"] == "| tstats count where index=main by host"
    for q in ("index=x [search index=y | head 1]", "| savedsearch x", "index=x | outputlookup y.csv",
              "index=main ` get_creds` | head 1"):
        sc.parse_error("sk", q)
        assert sent["postargs"]["parse_only"] == "t", q
    try:
        sc.parse_error("sk", "index=boom")
    except RuntimeError:
        pass
    else:
        raise AssertionError("a 503 is not a verdict on the SPL")


def test_unknown_user_404_marks_nothing(monkeypatch):
    # ent 10.4.1, nonexistent user: HTTP 404 {"type":"ERROR","text":"Action forbidden."}
    _fake_rest(monkeypatch, lambda q: (types.SimpleNamespace(status=404),
                                       b'{"messages":[{"type":"ERROR","text":"Action forbidden."}]}'))
    clusters = [{"recommendation": f"`{BAD_LOOKUP}`"}]
    sc.mark_clusters(clusters, "sk", "ghost")
    assert "spl_check" not in clusters[0]


# ------------------------------------------------------------- index names (rc14)
KNOWN = {"main": 0, "fw": 120, "rst_wp": 5, "os_metrics": None}


def _known(calls=None):
    def indexes(sk, user=None, timeout=None):
        if calls is not None:
            calls.append(user)
        return KNOWN
    return indexes


def test_index_names_skip_wildcards_and_internal():
    assert sc.index_names('index=dns OR index="Windows" | stats count') == ["dns", "windows"]
    assert sc.index_names('index IN (fw, "proxy", rst_*) index=* index=_internal') == ["fw", "proxy"]
    assert sc.index_names("search _index_earliest=1 sourceindex=x index!=y | eval index=$i$") == []
    assert sc.index_names("index=dns，然后看") == ["dns"]
    assert sc.index_names("index=dns然后看") == []  # no delimiter after the name: not read


def test_index_names_skip_fields_literals_and_partial_names():
    # eval / fieldformat / where set or compare the index FIELD
    assert sc.index_names("| tstats count where index=* by index | eval index=lower(index)") == []
    assert sc.index_names('index=fw | eval index="security" | where index="x" | fieldformat index=upper(index)') == ["fw"]
    # tstats' own `where` names indexes to search
    assert sc.index_names("| tstats count where index=dns by host") == ["dns"]
    assert sc.index_names("| tstats count WHERE index IN (dns, fw) by host") == ["dns", "fw"]
    # quoted names need the closing quote; unquoted end at a delimiter
    assert sc.index_names('index="my idx" host=a') == []  # not a valid index name: no mark
    assert sc.index_names('index="unclosed host=a') == []
    assert sc.index_names("index=a.b | head 1") == []
    assert sc.index_names("index=x(1)") == []
    # inside a string literal it's text, not a search term
    assert sc.index_names('search "index=foo bar" | head 1') == []
    assert sc.index_names('index=fw msg="a | eval index=y" | stats count') == ["fw"]


def test_unknown_and_empty_indexes_are_marked():
    # rc13 zh triage: index=dns / index=windows don't exist; rc11: main has 0 events
    clusters = [{"recommendation": "`index=dns query=evil.com | stats count by src`"},
                {"recommendation": "`index=main host=ws1 | head 10` then `index=main | stats count`"},
                {"recommendation": "`index=fw src=1.2.3.4 | stats count` and `index=rst_* | head 1`"},
                {"recommendation": "`| mstats avg(cpu) WHERE index=os_metrics`"}]
    calls = []
    sc.mark_clusters(clusters, "sk", "alice", parse=_parser([]), indexes=_known(calls))
    assert calls == ["alice"]  # one list per result
    assert clusters[0]["spl_check"] == [{"spl": "index=dns query=evil.com | stats count by src",
                                         "kind": "index_missing", "index": "dns"}]
    assert [(m["kind"], m["index"]) for m in clusters[1]["spl_check"]] == [("index_empty", "main")]
    assert "spl_check" not in clusters[2] and "spl_check" not in clusters[3]  # unknown count: no verdict


def test_index_and_syntax_marks_side_by_side():
    result = {"recommended_actions": [f"`index=windows {BAD_LOOKUP}`"]}
    sc.mark_actions(result, "sk", parse=_parser(["lookup asset_list"]), indexes=_known())
    assert [m["kind"] for m in result["spl_check"]["0"]] == ["index_missing", "syntax"]


def test_no_index_named_no_list_fetched():
    calls = []
    sc.check([f"`{BAD_LOOKUP}`", "`index=* | head 1`"], "sk", _parser([]), indexes=_known(calls))
    assert calls == []


def test_index_list_failure_or_no_verdict_marks_no_index():
    def boom(sk, user=None, timeout=None):
        raise TimeoutError("timed out")
    for indexes in (boom, lambda *a: None):
        out = sc.check([f"`index=dns {BAD_LOOKUP}`"], "sk", _parser(["lookup"]), indexes=indexes)
        assert [m["kind"] for m in out[0]] == ["syntax"]  # syntax check goes on


def test_explain_investigation_field():
    result = {"investigation": ["Look at the user", "`index=dns | stats count`"]}
    sc.mark_actions(result, "sk", parse=_parser([]), indexes=_known(), field="investigation")
    assert list(result["spl_check"]) == ["1"] and result["spl_check"]["1"][0]["index"] == "dns"


def _fake_get(monkeypatch, replies):
    sent = []

    def fake(path, **kw):
        sent.append((path, kw["getargs"]))
        status, body = replies[path.rsplit("/", 1)[-1]]
        return types.SimpleNamespace(status=status), body
    monkeypatch.setattr(sys.modules["splunk.rest"], "simpleRequest", fake)
    return sent


def test_index_counts_reads_data_indexes(monkeypatch):
    sent = _fake_get(monkeypatch, {
        "peers": (200, b'{"entry":[]}'),
        "indexes": (200, b'{"entry":[{"name":"main","content":{"totalEventCount":0}},'
                         b'{"name":"FW","content":{"totalEventCount":"12"}},{"name":"m","content":{}}]}')})
    assert sc.index_counts("sk", "a b", 3) == {"main": 0, "fw": 12, "m": None}
    assert sent[1] == ("/servicesNS/a%20b/search/data/indexes", {"count": 0, "output_mode": "json", "datatype": "all"})


def test_index_counts_no_verdict_with_peers_or_error(monkeypatch):
    # a search head's data/indexes lists only its own indexes, not the peers'
    _fake_get(monkeypatch, {"peers": (200, b'{"entry":[{"name":"idx1:8089"}]}')})
    assert sc.index_counts("sk", "a") is None
    _fake_get(monkeypatch, {"peers": (200, b'{"entry":[]}'), "indexes": (200, b'{"entry":[]}')})
    assert sc.index_counts("sk", "a") is None
    _fake_get(monkeypatch, {"peers": (403, b"")})
    clusters = [{"recommendation": "`index=dns | head 1`"}]
    sc.mark_clusters(clusters, "sk", "a", parse=_parser([]))
    assert "spl_check" not in clusters[0]


def test_bare_message_keys_read_as_splunk_words(monkeypatch):
    # rc13 package smoke: prose `| sourcetype=linux:secure …`
    raw = "Missing or malformed messages.conf stanza for SEARCHFACTORY:UNKNOWN_OP__sourcetype"
    _fake_rest(monkeypatch, lambda q: (types.SimpleNamespace(status=400),
                                       ('{"messages":[{"type":"FATAL","text":"%s"}]}' % raw).encode()))
    assert sc.parse_error("sk", "| sourcetype=linux:secure | head 1") == "Unknown search command 'sourcetype'."
    other = "Missing or malformed messages.conf stanza for SEARCHFACTORY:OTHER__x"
    assert sc._readable(other) == other  # unmapped key: raw text kept
    assert sc._readable("Error in 'lookup' command") == "Error in 'lookup' command"


def test_empty_quoted_index_is_no_name():
    assert sc.index_names('index="" host=a') == []
    result = {"recommended_actions": ['`index="" | head 1`']}
    sc.mark_actions(result, "sk", parse=_parser([]), indexes=_known())
    assert "spl_check" not in result


def test_unexpected_failure_leaves_results_unmarked(monkeypatch):
    def boom(spl):
        raise AttributeError("bug")
    monkeypatch.setattr(sc, "index_names", boom)
    result = {"recommended_actions": [f"`index=dns {BAD_LOOKUP}`"]}
    sc.mark_actions(result, "sk", parse=_parser(["lookup"]), indexes=_known())
    assert [m["kind"] for m in result["spl_check"]["0"]] == ["syntax"]  # index part dropped, syntax kept
    monkeypatch.setattr(sc, "advice_spl", boom)
    clusters = [{"recommendation": "`index=dns | head 1`"}, "not a dict"]
    sc.mark_clusters(clusters, "sk", parse=_parser([]), indexes=_known())   # returns normally
    assert "spl_check" not in clusters[0]
    sc.mark_actions({"recommended_actions": ["x"]}, "sk", parse=_parser([]), indexes=_known())


def test_index_names_only_splunk_valid_names():
    assert sc.index_names('index IN (",") | head 1') == []
    assert sc.index_names('index="a\\"b" | head 1') == []
    assert sc.index_names('index="dns" index IN ("Proxy", "a b") | head 1') == ["dns", "proxy"]


def test_index_names_linear_on_long_advice():
    import time as t
    spl = "index=a " * 12500 + '"x" ' * 1000            # 104k chars, many matches and literals
    start = t.perf_counter()
    assert sc.index_names(spl) == ["a"]
    assert sc.index_names(" ".join(f"index=a{i}" for i in range(20000)))[-1].startswith("a")
    assert len(sc.index_names(" ".join(f"index=a{i}" for i in range(20000)))) < 3000  # capped scan
    assert t.perf_counter() - start < 5  # O(n²) took 5.4 s on 64k chars; linear is ~ms
