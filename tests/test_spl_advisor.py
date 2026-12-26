# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""SPL performance advisor: _audit folding, exclusions, rewrite verification,
and the handler's apply/revert backup round-trip (REST + KV mocked)."""
from __future__ import annotations

import json
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(_ROOT, "bin"), os.path.join(_ROOT, "bin", "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import copilot_spl_advisor as adv  # noqa: E402


def test_clean_spl_strips_quotes_and_search_prefix():
    assert adv.clean_spl("'search index=a | head 1'") == "index=a | head 1"
    assert adv.clean_spl('"| tstats count"') == "| tstats count"
    assert adv.clean_spl("search   index=b") == "index=b"


def test_slow_searches_excludes_own_and_internal_and_trims_to_top():
    rows = [
        {"search": "'search index=main | stats count by host'", "runs": "5", "total_s": "50", "scan": "10", "events": "5"},
        {"search": "'search index=_internal | stats count'", "runs": "9", "total_s": "900"},
        {"search": "'| copilot \"who failed\"'", "runs": "1", "total_s": "40"},
        {"search": "'search index=web sourcetype=access | timechart count'", "runs": "2", "total_s": "20"},
    ]
    seen = []

    def fake(spl):
        seen.append(spl)
        return [{"total": "0"}] if "scheduler" in spl else rows

    r = adv.slow_searches(fake, days=3, top=1)
    assert [x["spl"] for x in r["searches"]] == ["index=main | stats count by host"]
    assert r["days"] == 3 and r["total_run_s"] == 50.0
    assert r["scheduler"]["ratio"] is None  # zero scheduled runs → no ratio, no crash
    assert "earliest=-3d" in seen[0] and "| head 3" in seen[0]


def test_slow_searches_survives_missing_scheduler_log():
    def fake(spl):
        if "scheduler" in spl:
            raise RuntimeError("no such index")
        return []
    r = adv.slow_searches(fake)
    assert r["searches"] == [] and r["scheduler"] == {"total": 0, "skipped": 0, "ratio": None}


def test_verify_rewrite_reports_syntax_and_count():
    def fake(spl, window):
        assert window == "-24h"
        if "| eval bad" in spl:
            raise RuntimeError("Error in 'eval' command.")
        return [{"c": "7" if "fields" in spl else "7"}]
    v = adv.verify_rewrite(fake, "index=a | stats count", "index=a | fields x | stats count")
    assert v["count_equal"] is True and v["original"]["count"] == 7
    v = adv.verify_rewrite(fake, "index=a", "index=a | eval bad")
    assert v["optimized"]["syntax_ok"] is False and "'eval'" in v["optimized"]["error"]
    assert v["count_equal"] is None


def test_apply_backs_up_then_revert_restores(monkeypatch):
    """Handler-level round-trip with splunk.rest / KV stubbed out."""
    import types
    calls = []
    entry = {"entry": [{"links": {"edit": "/servicesNS/nobody/search/saved/searches/slow"},
                        "content": {"search": "index=* | stats count by host"}}]}

    def simple(path, sessionKey=None, method="GET", postargs=None, raiseAllErrors=True):
        calls.append((method, path, postargs))
        return None, json.dumps(entry)

    fake_rest = types.SimpleNamespace(simpleRequest=simple)
    store = {}

    class KV:
        def __init__(self, sk): pass
        def upsert(self, col, key, doc): store[key] = doc
        def get(self, col, key): return store.get(key)
        def delete(self, col, key): store.pop(key, None)

    monkeypatch.setitem(sys.modules, "copilot_kvstore", types.SimpleNamespace(KVStore=KV))
    import copilot_platform_handler as h
    monkeypatch.setattr(h, "rest", fake_rest)
    monkeypatch.setattr(h, "audit_record", lambda *a, **k: None)

    class Conf(dict):
        def append(self, k, v): self.setdefault("result", {})[k] = v

    class H(h.CopilotPlatformHandler):
        def __init__(self, args): self._a = args; self.userName = "admin"
        def _arg(self, key, default=None): return self._a.get(key, default)
        def getSessionKey(self): return "sk"

    out = Conf(); out["result"] = out
    H({"savedsearch": "slow", "spl": "index=main | stats count by host"})._apply(out)
    assert calls[-1][0] == "POST" and calls[-1][2] == {"search": "index=main | stats count by host"}
    assert any(json.loads(d["value"])["spl"] == "index=* | stats count by host" for d in store.values())

    out2 = Conf(); out2["result"] = out2
    H({"savedsearch": "slow"})._apply(out2, revert=True)
    assert calls[-1][2] == {"search": "index=* | stats count by host"}
    assert out2["spl"] == "index=* | stats count by host"


def test_apply_rejects_non_read_only(monkeypatch):
    import types
    import pytest
    from copilot_api_errors import ApiError
    entry = {"entry": [{"links": {"edit": "/x"}, "content": {"search": "index=a"}}]}
    monkeypatch.setitem(sys.modules, "copilot_kvstore", types.SimpleNamespace(KVStore=lambda sk: None))
    import copilot_platform_handler as h
    monkeypatch.setattr(h, "rest", types.SimpleNamespace(simpleRequest=lambda *a, **k: (None, json.dumps(entry))))

    class H(h.CopilotPlatformHandler):
        def __init__(self): self.userName = "admin"
        def _arg(self, key, default=None): return {"savedsearch": "s", "spl": "index=a | delete"}.get(key, default)
        def getSessionKey(self): return "sk"

    with pytest.raises(ApiError):
        H()._apply({"result": None})
