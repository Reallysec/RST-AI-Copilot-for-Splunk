# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""`_extract_first_json_object` tolerance: fenced JSON, prose-wrapped JSON, and a
Python dict repr (single quotes / True / None) that ark/doubao emitted on the
agentic triage path once thinking was disabled — the whole batch then fell
back to the slow requests engine for a formatting slip."""
from __future__ import annotations

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(_ROOT, "bin"), os.path.join(_ROOT, "bin", "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from copilot_llm import _extract_first_json_object as ext  # noqa: E402


def test_plain_and_prose_wrapped_json():
    assert ext('{"a": 1}') == {"a": 1}
    assert ext('Sure, here: {"a": {"b": [1, 2]}} done') == {"a": {"b": [1, 2]}}


def test_python_dict_repr_is_accepted():
    s = "{'clusters': [{'cluster_id': 'c1', 'fp': True, 'note': None, \"q\": 'it\\'s'}]}"
    assert ext(s) == {"clusters": [{"cluster_id": "c1", "fp": True, "note": None, "q": "it's"}]}


def test_unescaped_spl_regex_is_repaired():
    # The model wrote rex's \S and \d straight into the JSON string; the JSON
    # literals (true / null) also rule out the Python-repr fallback.
    s = r'{"spl": "index=a | rex \"from (?<ip>\S+) port \d+\" | stats count by ip", "ok": true, "x": null}'
    assert ext(s) == {"spl": r'index=a | rex "from (?<ip>\S+) port \d+" | stats count by ip', "ok": True, "x": None}
    # Already-valid escapes survive untouched: \\S, \n, \".
    s = r'{"spl": "rex \"(?<ip>\\S+)\"", "note": "a\nb"}'
    assert ext(s) == {"spl": r'rex "(?<ip>\S+)"', "note": "a\nb"}


def test_garbage_and_non_dict_literals_rejected():
    assert ext("no braces here") is None
    assert ext("{'a': __import__('os')}") is None  # not a literal → None, never executed
    assert ext("[1, 2, 3]") is None
