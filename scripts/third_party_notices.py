#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Write <app_dir>/THIRD-PARTY-NOTICES for a staged (or extracted) app.

    python scripts/third_party_notices.py dist/rst_splunk_ai_copilot

Run AFTER vendoring (selfcontained) and after the frontend build:

  * Python: every *.dist-info under <app_dir>/bin/lib — name, version, license
    (License-Expression > License > classifiers) and the license / NOTICE files
    the wheel ships. A package without any says so in that section.
  * Web UI: appserver/static/copilot_ui/THIRD-PARTY-LICENSES.txt, written by
    the frontend build (frontend/scripts/third_party_licenses.mjs).

Stdlib only: it also runs inside the Linux builder container (build_both.ps1).
"""
from __future__ import annotations

import pathlib
import re
import sys
from email.parser import HeaderParser

RULE = "\n\n" + "=" * 78 + "\n\n"
_LICENSE_FILE = re.compile(r"^(licen[cs]e|copying|notice|authors)", re.I)
_WEB_UI = pathlib.Path("appserver/static/copilot_ui/THIRD-PARTY-LICENSES.txt")


def _license(meta) -> str:
    if meta.get("License-Expression"):
        return meta["License-Expression"].strip()
    text = (meta.get("License") or "").strip()
    if text and "\n" not in text and len(text) < 100:  # some put the full text here
        return text
    classifiers = [c.split("::")[-1].strip() for c in meta.get_all("Classifier") or []
                   if c.startswith("License ::")]
    if classifiers:
        return "; ".join(classifiers)
    return text.splitlines()[0] if text else "UNKNOWN"


def _source(meta) -> str:
    for url in meta.get_all("Project-URL") or []:
        label, _, link = url.partition(",")
        if label.strip().lower() in ("source", "source code", "repository", "code", "github"):
            return link.strip()
    return meta.get("Home-page") or f"https://pypi.org/project/{meta['Name']}/{meta['Version']}/"


def python_section(lib: pathlib.Path) -> str:
    entries = []
    for info in sorted(lib.glob("**/*.dist-info"), key=lambda p: p.name.lower()):
        meta_file = info / "METADATA"
        if not meta_file.is_file():
            continue
        meta = HeaderParser().parsestr(meta_file.read_text("utf-8", "replace"))
        lic = _license(meta)
        lines = [f"{meta['Name']} {meta['Version']}", f"License: {lic}", f"Source: {_source(meta)}"]
        if "MPL" in lic or "Mozilla Public License" in lic:
            lines.append("Distributed unmodified, as published on PyPI "
                         f"(https://pypi.org/project/{meta['Name']}/{meta['Version']}/); "
                         "its source code is available at the address above.")
        files = sorted(p for p in info.rglob("*")
                       if p.is_file() and (_LICENSE_FILE.match(p.name) or "licenses" in p.parts))
        for f in files:
            lines.append(f"--- {f.relative_to(info).as_posix()} ---\n"
                         + f.read_text("utf-8", "replace").strip())
        if not files:
            lines.append("(no license file in the wheel; see the source address above)")
        entries.append("\n".join(lines))
    if not entries:
        return ("Python: this package vendors no third-party Python packages "
                "(bin/lib holds only RST's own license SDK).")
    return f"Python packages vendored in bin/lib ({len(entries)}):" + RULE + RULE.join(entries)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    app = pathlib.Path(sys.argv[1])
    web = app / _WEB_UI
    if not web.is_file():
        print(f"missing {web} - build the frontend first (npm run build)", file=sys.stderr)
        return 1
    parts = [
        "RST AI Copilot for Splunk - third-party notices\n\n"
        "This product includes the third-party software listed below, each under\n"
        "its own license. RST AI Copilot for Splunk itself is licensed under the\n"
        "End User License Agreement in the LICENSE file.",
        python_section(app / "bin" / "lib"),
        "Web UI (appserver/static/copilot_ui):\n\n" + web.read_text("utf-8").strip(),
    ]
    out = app / "THIRD-PARTY-NOTICES"
    out.write_text(RULE.join(parts) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
