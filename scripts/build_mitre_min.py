#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Rebuild default/data/mitre/enterprise-attack.min.json from MITRE CTI.

Why a slimmed copy: the App must draw the ATT&CK matrix offline (customers'
search heads rarely reach GitHub), and the full STIX bundle is ~40 MB. We keep
only what the heat map needs — 14 tactics in kill-chain order plus every
non-deprecated technique / sub-technique with its id, name and tactic list.

Usage (network required; re-run when a new ATT&CK version ships):
    python scripts/build_mitre_min.py            # fetch from GitHub
    python scripts/build_mitre_min.py path.json  # from a local STIX bundle
"""
from __future__ import annotations

import datetime as dt
import json
import sys
import urllib.request
from pathlib import Path

SRC = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
OUT = Path(__file__).resolve().parent.parent / "default" / "data" / "mitre" / "enterprise-attack.min.json"


def _ext_id(obj: dict) -> str:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack":
            return str(ref.get("external_id") or "")
    return ""


def slim(bundle: dict) -> dict:
    objs = bundle.get("objects") or []
    # x-mitre-tactic: shortname (e.g. "initial-access") is what techniques reference.
    tactics = {}
    for o in objs:
        if o.get("type") == "x-mitre-tactic" and not o.get("x_mitre_deprecated") and not o.get("revoked"):
            tactics[o["x_mitre_shortname"]] = {"id": _ext_id(o), "name": o["name"], "short": o["x_mitre_shortname"]}
    # Kill-chain order comes from the x-mitre-matrix object, not the tactic objects.
    order: list[str] = []
    for o in objs:
        if o.get("type") == "x-mitre-matrix" and o.get("name") == "Enterprise ATT&CK":
            id_to_short = {t["id"]: t["short"] for t in tactics.values()}
            by_stix = {}
            for t in objs:
                if t.get("type") == "x-mitre-tactic":
                    by_stix[t["id"]] = t["x_mitre_shortname"]
            order = [by_stix[r] for r in o.get("tactic_refs", []) if r in by_stix and by_stix[r] in tactics]
            del id_to_short
    if not order:
        order = sorted(tactics)
    techniques = []
    for o in objs:
        if o.get("type") != "attack-pattern" or o.get("x_mitre_deprecated") or o.get("revoked"):
            continue
        tid = _ext_id(o)
        if not tid.startswith("T"):
            continue
        tacs = [kc["phase_name"] for kc in o.get("kill_chain_phases") or []
                if kc.get("kill_chain_name") == "mitre-attack" and kc["phase_name"] in tactics]
        techniques.append({"id": tid, "name": o["name"], "tactics": tacs,
                           "is_sub": bool(o.get("x_mitre_is_subtechnique"))})
    techniques.sort(key=lambda t: t["id"])
    # The GitHub bundle carries no x-mitre-collection; fall back to the newest
    # `modified` stamp so the file still says which snapshot it came from.
    version = ""
    for o in objs:
        if o.get("type") == "x-mitre-collection":
            version = str(o.get("x_mitre_version") or "")
            break
    if not version:
        version = "snapshot-" + max((str(o.get("modified") or "") for o in objs), default="")[:10]
    return {
        "attack_version": version,
        "fetched_at": dt.date.today().isoformat(),
        "source": SRC,
        "tactics": [tactics[s] for s in order],
        "techniques": techniques,
    }


def main(argv: list[str]) -> int:
    if len(argv) > 1:
        bundle = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    else:
        with urllib.request.urlopen(SRC, timeout=120) as r:  # noqa: S310 — fixed https URL
            bundle = json.load(r)
    out = slim(bundle)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    subs = sum(1 for t in out["techniques"] if t["is_sub"])
    print(f"ATT&CK {out['attack_version']}: {len(out['tactics'])} tactics, "
          f"{len(out['techniques']) - subs} techniques + {subs} sub-techniques -> {OUT} "
          f"({OUT.stat().st_size // 1024} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
