# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""MITRE ATT&CK 覆盖 —— 内置精简表 + 从 saved searches 算「每个技术有几条规则」。

表来自 `scripts/build_mitre_min.py`（离线，搜索头通常不出网）。覆盖来源三种，
按优先级：
  1. 本 App 部署的规则：copilot_deploy 把 rule.mitre 写进 description 的
     「MITRE: T1110, T1078」一行；
  2. ES 关联搜索：`action.correlationsearch.annotations` 是 JSON，里面
     `mitre_attack: ["T1110", ...]`；
  3. 其它 app：`action.notable.param.mitre_attack`（逗号串），再不行就在
     description / 名字里 `T\\d{4}(\\.\\d{3})?` 正则兜底。
sub-technique 记在自己那格，同时算进父技术 —— 热图按父格上色，hover 再展开。
"""
from __future__ import annotations

import json
import os
import re
from functools import lru_cache

_HERE = os.path.dirname(os.path.abspath(__file__))
DATA_PATH = os.path.join(_HERE, "..", "default", "data", "mitre", "enterprise-attack.min.json")
_TID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


@lru_cache(maxsize=1)
def load() -> dict:
    with open(DATA_PATH, encoding="utf-8") as f:
        return json.load(f)


def technique_ids(text: str) -> list[str]:
    """Dedup, order-preserving T-ids found in free text."""
    seen: list[str] = []
    for m in _TID.findall(text or ""):
        if m not in seen:
            seen.append(m)
    return seen


def techniques_of(entry: dict) -> list[str]:
    """T-ids one saved-search entry claims, from the three sources above."""
    c = entry.get("content") or {}
    ids: list[str] = []
    ann = c.get("action.correlationsearch.annotations")
    if ann:
        try:
            data = json.loads(ann) if isinstance(ann, str) else ann
            ids += [str(x) for x in (data.get("mitre_attack") or [])]
        except (ValueError, AttributeError):
            ids += technique_ids(str(ann))
    ids += technique_ids(str(c.get("action.notable.param.mitre_attack") or ""))
    ids += technique_ids(str(c.get("description") or ""))
    ids += technique_ids(str(entry.get("name") or ""))
    out: list[str] = []
    for t in ids:
        t = t.upper()
        if t not in out:
            out.append(t)
    return out


def coverage(entries: list[dict], app_name: str) -> dict:
    """Per-technique rule list + per-tactic totals.

    `entries` = saved/searches JSON entries (any app). Returns
    {techniques: {tid: {count, rules:[{name, app, enabled, own}]}},
     tactics: [{short, id, name, total, covered}], total, covered, rules_scanned}
    """
    table = load()
    known = {t["id"]: t for t in table["techniques"]}
    per: dict[str, dict] = {}

    def _add(tid: str, rule: dict) -> None:
        cell = per.setdefault(tid, {"count": 0, "rules": []})
        if any(r["name"] == rule["name"] and r["app"] == rule["app"] for r in cell["rules"]):
            return
        cell["rules"].append(rule)
        cell["count"] += 1

    scanned = 0
    for e in entries:
        tids = techniques_of(e)
        if not tids:
            continue
        scanned += 1
        c = e.get("content") or {}
        app = (e.get("acl") or {}).get("app") or ""
        disabled = str(c.get("disabled", "0")).lower() in ("1", "true")
        scheduled = str(c.get("is_scheduled", "0")).lower() in ("1", "true")
        rule = {"name": e.get("name") or "", "app": app, "own": app == app_name,
                "enabled": scheduled and not disabled}
        for tid in tids:
            if tid not in known:
                continue
            _add(tid, rule)
            if "." in tid:  # sub-technique also counts for its parent cell
                _add(tid.split(".")[0], rule)

    tactics = []
    for tac in table["tactics"]:
        parents = [t["id"] for t in table["techniques"] if not t["is_sub"] and tac["short"] in t["tactics"]]
        cov = sum(1 for tid in parents if per.get(tid, {}).get("count"))
        tactics.append({**tac, "total": len(parents), "covered": cov})
    # Global counts are per unique technique — T1078 sits in four tactics but is one technique.
    all_parents = [t["id"] for t in table["techniques"] if not t["is_sub"]]
    covered_all = sum(1 for tid in all_parents if per.get(tid, {}).get("count"))
    return {"techniques": per, "tactics": tactics, "total": len(all_parents),
            "covered": covered_all, "rules_scanned": scanned,
            "attack_version": table.get("attack_version", "")}


def demo() -> None:
    table = load()
    assert len(table["tactics"]) >= 14 and len(table["techniques"]) > 500
    assert technique_ids("MITRE: T1110, T1078.004 and t9999x") == ["T1110", "T1078.004"]
    entries = [
        {"name": "own", "acl": {"app": "rst"}, "content": {"description": "x\nMITRE: T1110", "is_scheduled": "1"}},
        {"name": "es", "acl": {"app": "SA-ES"}, "content": {"action.correlationsearch.annotations": '{"mitre_attack":["T1110.001"]}'}},
        {"name": "other", "acl": {"app": "search"}, "content": {"action.notable.param.mitre_attack": "T1078"}},
        {"name": "plain", "acl": {"app": "search"}, "content": {"search": "index=x"}},
    ]
    cov = coverage(entries, "rst")
    assert cov["rules_scanned"] == 3
    assert cov["techniques"]["T1110"]["count"] == 2  # own + sub-technique parent roll-up
    assert cov["techniques"]["T1110.001"]["count"] == 1
    assert cov["techniques"]["T1110"]["rules"][0]["own"] and cov["techniques"]["T1110"]["rules"][0]["enabled"]
    assert cov["covered"] == 2 and cov["total"] > 200
    print("copilot_mitre demo ok", cov["attack_version"])


if __name__ == "__main__":
    demo()
