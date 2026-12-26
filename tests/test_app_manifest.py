# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""app.manifest platformRequirements must be a value Splunkbase's upload check accepts.

The upload check rejected "10.0,10.1,...,10.5" (a semantic-version spec in which a
comma means AND, so it matched nothing) and then ">=10.0,<10.6", although the
public Packaging Toolkit accepts the latter. Across semantic_version 2.6 to 2.10,
Spec / SimpleSpec / NpmSpec, and supported versions written as "10.0" (partial)
or coerced to "10.0.0", only "*" matched every time. The supported range
(10.0 to 10.5) is declared in the Splunkbase listing and the docs instead.
"""
import json
import os

MANIFEST = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app.manifest")


def test_enterprise_requirement_is_the_wildcard():
    req = json.load(open(MANIFEST, encoding="utf-8"))["platformRequirements"]["splunk"]
    assert req == {"Enterprise": "*"}, req
