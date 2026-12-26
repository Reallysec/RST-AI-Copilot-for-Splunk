# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""OS 版本 EOL 自动判定 + endoflife 载荷归一（纯，离线友好）。

从 Elastic baseline/{eol,eol_catalog}.py 港。判定确定性：
  - judge_eol 吃注入的 today: date + 注入的 lookup(product, cycle)（同步），内部不读
    now、不触外网 → 可复现可测。判定期只查本地 catalog（copilot_eol_catalog KV），
    外网拉取隔离在 scripts/eol_sync（带外、可跳过）。
  - eol_catalog transform 把 endoflife 多态 `eol`（日期串 | true | false | 缺失）归一。

engine 对 operator==eol 单开分支调 judge_eol，纯函数 evaluate 保持纯净。
无 Splunk 依赖 → `python copilot_baseline_eol.py` 离线跑 demo()。

verdict 矩阵:
  os_version 无结果行            → error
  发行版名映射不到 slug          → manual_review
  slug 已知但 catalog 无该 cycle → error（缓存缺项，需同步）
  catalog eol 日期已过 today      → fail
  catalog eol 日期未过 / 当天      → pass
  catalog eol == "false"          → pass
  catalog eol == "true"           → fail
  catalog eol 不可解析            → error
"""
from __future__ import annotations

from datetime import date
from typing import Any, Callable, Optional

from copilot_baseline_core import VERDICT_ERROR, VERDICT_FAIL, VERDICT_MANUAL, VERDICT_PASS

SOURCE = "endoflife.date"

# 发行版名（os_version.name）→ endoflife slug。子串匹配，按序首个命中。
# 顺序敏感：更专有的名字排前（almalinux/rocky 不含 centos；red hat → rhel）。
_SLUG_TABLE: tuple[tuple[str, str], ...] = (
    ("almalinux", "almalinux"),
    ("rocky", "rocky"),
    ("centos", "centos"),
    ("red hat", "rhel"),
    ("rhel", "rhel"),
    ("ubuntu", "ubuntu"),
    ("debian", "debian"),
    ("amazon", "amazon-linux"),
    ("oracle", "oracle-linux"),
    ("suse linux enterprise", "sles"),
    ("sles", "sles"),
    ("opensuse", "opensuse-leap"),
    ("fedora", "fedora"),
)

# cycle 取「主.次」而非仅主版本的产品（版本粒度到点后一位）。
# sles / opensuse-leap 的 endoflife cycle 也是 主.次（如 15.4、15.5），只取主版本
# 会截成 "15"（catalog 无此键）→ eol_lookup 永远 None → 这些发行版评不出。
_MINOR_CYCLE_SLUGS = frozenset({"ubuntu", "sles", "opensuse-leap"})

# 首批常见发行版 slug（endoflife.date 产品名）。客户内网同步时按此拉取。
DEFAULT_PRODUCTS: tuple[str, ...] = (
    "centos", "rhel", "ubuntu", "debian", "almalinux", "rocky",
    "amazon-linux", "oracle-linux", "sles", "opensuse-leap", "fedora",
)

# lookup(product, cycle) -> catalog doc | None（同步注入）。
LookupFn = Callable[[str, str], Optional[dict]]


# ---- EOL 判定（eol.py 港，async→sync）--------------------------------------

def extract_os(rows: list[dict[str, Any]]) -> Optional[tuple[str, str]]:
    """从 os_version 结果行取 (name, version)。首行即可（每主机一条 os_version）。"""
    if not rows:
        return None
    row = rows[0] or {}
    name = row.get("name")
    version = row.get("version")
    if not name:
        return None
    return str(name), str(version or "")


def _match_slug(text: str) -> Optional[str]:
    low = text.strip().lower()
    if not low:
        return None
    return next((slug for key, slug in _SLUG_TABLE if key in low), None)


def to_slug(name: str, platform: str = "") -> Optional[str]:
    """发行版名 → endoflife slug；名字匹配不到时回退 platform；仍无 → None。"""
    return _match_slug(name or "") or _match_slug(platform or "")


def to_cycle(slug: str, version: str) -> Optional[str]:
    """版本号 → endoflife cycle。ubuntu 取 主.次，其余取主版本。无法解析 → None。"""
    token = (version or "").strip().split()[0] if (version or "").strip() else ""
    parts = token.split(".") if token else []
    nums = [p for p in parts if p.isdigit()]
    if not nums:
        return None
    if slug in _MINOR_CYCLE_SLUGS and len(nums) >= 2:
        return f"{nums[0]}.{nums[1]}"
    return nums[0]


def _parse_date(s: str) -> Optional[date]:
    try:
        return date.fromisoformat(s)
    except (TypeError, ValueError):
        return None


def compare_eol(eol_raw: Optional[str], today: date) -> str:
    """EOL 原始值（日期串 / "true" / "false"）+ today → verdict。

    日期语义：EOL 当天仍算受支持最后一日 → pass；次日起 fail。
    """
    if eol_raw is None:
        return VERDICT_ERROR
    low = eol_raw.strip().lower()
    if low == "false":
        return VERDICT_PASS      # 尚未 EOL
    if low == "true":
        return VERDICT_FAIL      # 已 EOL（无具体日期）
    d = _parse_date(eol_raw.strip())
    if d is None:
        return VERDICT_ERROR
    return VERDICT_FAIL if today > d else VERDICT_PASS


def decide(name: str, version: str, slug: str, cycle: str,
           entry: Optional[dict], today: date) -> tuple[str, str]:
    """slug/cycle 已定后，结合 catalog entry 出 (verdict, actual)。纯函数。"""
    if entry is None:
        return VERDICT_ERROR, f"eol-catalog 缺 {slug}:{cycle}（需运行 eol_sync 同步）"
    eol_raw = entry.get("eol_raw")
    verdict = compare_eol(eol_raw, today)
    actual = f"{name} {version} → {slug}:{cycle} EOL={eol_raw or '未知'}"
    return verdict, actual


def judge_eol(rows: list[dict[str, Any]], today: date, lookup: LookupFn) -> tuple[str, str]:
    """EOL 判定编排：取 OS → slug/cycle → 查本地 catalog → 判定。lookup 同步注入。"""
    os_info = extract_os(rows)
    if os_info is None:
        return VERDICT_ERROR, "os_version 无结果（拿不到 OS 名/版本，无法判定 EOL）"
    name, version = os_info

    slug = to_slug(name, str((rows[0] or {}).get("platform") or ""))
    if slug is None:
        return VERDICT_MANUAL, f"未知发行版「{name}」，无 EOL 数据源，转人工"

    cycle = to_cycle(slug, version)
    if cycle is None:
        return VERDICT_ERROR, f"版本「{version}」无法解析出 cycle（{slug}）"

    entry = lookup(slug, cycle)
    return decide(name, version, slug, cycle, entry, today)


# ---- endoflife 载荷归一（eol_catalog.py 港）--------------------------------

def _is_date_str(v: Any) -> bool:
    """粗判 YYYY-MM-DD（endoflife 日期形态）。严格解析留给 compare_eol。"""
    if not isinstance(v, str):
        return False
    parts = v.split("-")
    return len(parts) == 3 and all(p.isdigit() for p in parts)


def _normalize_eol(raw: Any) -> tuple[Optional[str], str]:
    """endoflife eol 多态值 → (eol_date_or_none, eol_raw)。"""
    if isinstance(raw, bool):
        return None, ("true" if raw else "false")
    if _is_date_str(raw):
        return raw, raw
    if isinstance(raw, str) and raw.strip().lower() in ("true", "false"):
        return None, raw.strip().lower()
    return None, ""


def _date_or_none(v: Any) -> Optional[str]:
    return v if _is_date_str(v) else None


def transform_release(product: str, obj: dict[str, Any], synced_at: str) -> dict[str, Any]:
    """一个 endoflife cycle 对象 → 一条 catalog doc（不可变构造）。"""
    eol_date, eol_raw = _normalize_eol(obj.get("eol"))
    return {
        "product": product,
        "cycle": str(obj.get("cycle", "")),
        "eol": eol_date,
        "eol_raw": eol_raw,
        "release_date": _date_or_none(obj.get("releaseDate")),
        "latest": str(obj.get("latest") or ""),
        "synced_at": synced_at,
        "source": SOURCE,
    }


def transform_payload(product: str, payload: list[dict[str, Any]], synced_at: str) -> list[dict[str, Any]]:
    """整个产品的 cycle 列表 → doc 列表。"""
    return [transform_release(product, obj, synced_at) for obj in (payload or [])]


def doc_id(doc: dict[str, Any]) -> str:
    """幂等文档 id = product:cycle。"""
    return f"{doc['product']}:{doc['cycle']}"


# ---- 离线自检 --------------------------------------------------------------
def demo() -> None:
    today = date(2026, 7, 12)

    # slug / cycle 解析
    assert to_slug("Ubuntu 22.04.3 LTS") == "ubuntu"
    assert to_slug("Red Hat Enterprise Linux") == "rhel"
    assert to_slug("AlmaLinux") == "almalinux"     # 不误判成 centos
    assert to_slug("Windows 11") is None
    assert to_slug("", "ubuntu") == "ubuntu"        # 回退 platform
    assert to_cycle("ubuntu", "22.04.3") == "22.04"  # 主.次
    assert to_cycle("sles", "15.4") == "15.4"        # 主.次（endoflife cycle 是 15.4，非 15）
    assert to_cycle("opensuse-leap", "15.5") == "15.5"
    assert to_cycle("rhel", "8.9") == "8"            # 主版本
    assert to_cycle("rhel", "unknown") is None

    # compare_eol 日期边界
    assert compare_eol("false", today) == VERDICT_PASS
    assert compare_eol("true", today) == VERDICT_FAIL
    assert compare_eol("2026-07-12", today) == VERDICT_PASS    # 当天仍支持
    assert compare_eol("2026-07-11", today) == VERDICT_FAIL    # 昨天已过
    assert compare_eol("2030-01-01", today) == VERDICT_PASS
    assert compare_eol(None, today) == VERDICT_ERROR
    assert compare_eol("nonsense", today) == VERDICT_ERROR

    # judge_eol 编排（注入 lookup）
    catalog = {("ubuntu", "18.04"): {"eol_raw": "2023-05-31"},
               ("rhel", "9"): {"eol_raw": "false"}}
    lookup = lambda p, c: catalog.get((p, c))
    v, a = judge_eol([{"name": "Ubuntu", "version": "18.04.6"}], today, lookup)
    assert v == VERDICT_FAIL and "ubuntu:18.04" in a, (v, a)
    v, a = judge_eol([{"name": "RHEL", "version": "9.3"}], today, lookup)
    assert v == VERDICT_PASS, (v, a)
    assert judge_eol([], today, lookup)[0] == VERDICT_ERROR                  # 无行
    assert judge_eol([{"name": "Windows"}], today, lookup)[0] == VERDICT_MANUAL  # 未知发行版
    assert judge_eol([{"name": "Ubuntu", "version": "18.04"}], today, lambda p, c: None)[0] == VERDICT_ERROR  # catalog 缺

    # endoflife 归一
    assert _normalize_eol("2023-05-31") == ("2023-05-31", "2023-05-31")
    assert _normalize_eol(True) == (None, "true")
    assert _normalize_eol(False) == (None, "false")
    assert _normalize_eol(None) == (None, "")
    doc = transform_release("ubuntu", {"cycle": "18.04", "eol": True, "latest": "18.04.6"}, "2026-07-12T00:00:00Z")
    assert doc["eol"] is None and doc["eol_raw"] == "true" and doc["source"] == SOURCE
    assert doc_id(doc) == "ubuntu:18.04"
    docs = transform_payload("rhel", [{"cycle": "9", "eol": "2032-05-31"}], "t")
    assert docs[0]["eol"] == "2032-05-31" and docs[0]["cycle"] == "9"

    print("copilot_baseline_eol self-check OK")


if __name__ == "__main__":
    demo()
