# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""基线数据层 —— 从 CIM/Endpoint datamodel via tstats 取判定行。

Elastic 版从 osquery 结果索引按 (host, pack_query==rule_id) 取「预采集」行；Splunk
没有 osquery 预采集，改为：每条规则自带一段 SPL collect_query（作者写成 over
CIM/Endpoint datamodel 的 tstats/search），数据层跑该 SPL 一次取回**全主机**当前配置态
行，按 host 字段分组，引擎再逐主机切片判定。一条规则一次 dispatch（不是 hosts×rules
次搜索）—— Splunk 上每次 dispatch 都贵，这样省搜索。

三段（对应 Elastic field_detect / query_builder / result_reader）合成一个模块 = 一个
离线自检。纯 SPL 拼装 + 分组离线可测；取数走注入的 `search(spl, count)` 回调（默认绑
copilot_schema.oneshot，RBAC 按调用者过滤），无顶层 splunk import ——
`python copilot_baseline_data.py` 离线跑 demo()。
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Any, Callable, Optional

from copilot_baseline_core import require_read_only

logger = logging.getLogger("rst.baseline.data")

# ============================================================================
# field_detect —— CIM 字段解析（Splunk 版：无 mapping 探针，env 覆盖 > 默认常量）
# ============================================================================
# ES 版要跨 Fleet/Osquery 版本探测字段名；Splunk CIM 字段名是标准常量（Endpoint
# datamodel 主机字段 = dest），无需运行时探针。仅保留 env 逃生口给非标字段的客户。

DEFAULT_HOST_FIELD = "dest"          # CIM Endpoint 主机标识字段
# 枚举主机的默认源：Endpoint datamodel 里出现过的主机集合。未加速/无该 datamodel 的
# 客户用 env 覆盖成自己的 SPL（须输出一列 = host_field）。
DEFAULT_HOST_SOURCE = (
    "| tstats count from datamodel=Endpoint.Processes by Processes.dest "
    "| rename Processes.dest as dest | fields dest"
)
# Each host's operating system, from the CIM Compute_Inventory model, so a
# Windows rule is not judged on a Linux host (and the other way round). Hosts
# missing from the inventory get every rule, as before.
DEFAULT_PLATFORM_SOURCE = (
    "| tstats latest(All_Inventory.OS.os) as os from datamodel=Compute_Inventory.All_Inventory "
    "where nodename=All_Inventory.OS by All_Inventory.dest | rename All_Inventory.dest as dest"
)
_LINUX_OS = ("linux", "ubuntu", "debian", "centos", "red hat", "redhat", "rhel", "fedora", "suse", "sles",
             "alma", "rocky", "amazon", "oracle", "kylin", "uos", "euler", "anolis", "alpine")


def os_platform(os_name: str) -> str:
    """'windows' / 'linux' for a CIM `os` value, '' when it is neither or unknown."""
    s = (os_name or "").lower()
    if "windows" in s:
        return "windows"
    if any(k in s for k in _LINUX_OS):
        return "linux"
    return ""


def host_platforms(search: SearchFn, fm: "FieldMap") -> dict:
    """{host: 'windows'|'linux'} for the hosts the inventory knows; {} when it can't be read."""
    try:
        rows = search(DEFAULT_PLATFORM_SOURCE)
    except Exception:  # noqa: BLE001 — no Compute_Inventory → no platform filtering
        return {}
    out = {}
    for r in rows or []:
        host, plat = _host_of(r, fm), os_platform(str(r.get("os") or ""))
        if host and plat:
            out[host] = plat
    return out


# 分组时容忍这些常见 host 别名（rule 作者 tstats by Endpoint.dest 可能没 rename）。
_HOST_ALIASES = ("dest", "host", "Ports.dest", "Services.dest", "Processes.dest", "All_Inventory.dest",
                 "Endpoint.dest", "hostname", "ComputerName")

_ENV_HOST = "RST_BASELINE_HOST_FIELD"
_ENV_HOST_SOURCE = "RST_BASELINE_HOST_SOURCE"


@dataclass(frozen=True)
class FieldMap:
    host_field: str
    host_source: str
    source: str          # "env" | "default"

    def as_dict(self) -> dict[str, Any]:
        return {"host_field": self.host_field, "host_source": self.host_source, "source": self.source}


def detect() -> FieldMap:
    """解析 FieldMap：env 覆盖 > 默认常量。纯函数（只读 env），便于测试。"""
    env_host = os.environ.get(_ENV_HOST, "").strip()
    env_source = os.environ.get(_ENV_HOST_SOURCE, "").strip()
    host = env_host or DEFAULT_HOST_FIELD
    source_spl = env_source or DEFAULT_HOST_SOURCE
    origin = "env" if (env_host or env_source) else "default"
    return FieldMap(host_field=host, host_source=source_spl, source=origin)


# ============================================================================
# query_builder —— 确定性 SPL 拼装（判定取数不走 LLM）
# ============================================================================


def spl_quote(v: str) -> str:
    """转义成双引号 SPL 串字面量（防注入）：反斜杠、双引号。"""
    return str(v).replace("\\", "\\\\").replace('"', '\\"')


def scope_to_host(collect_query: str, host: str, fm: FieldMap) -> str:
    """把规则 collect SPL 限定到单台主机（手动单机巡检用）。追加 `| search host=..`。"""
    q = (collect_query or "").strip()
    return f'{q} | search {fm.host_field}="{spl_quote(host)}"'


def build_hosts_spl(fm: FieldMap) -> str:
    """枚举有数据的主机集合的 SPL。"""
    return fm.host_source


# ============================================================================
# result_reader —— 跑 collect SPL、按 host 分组
# ============================================================================

SearchFn = Callable[[str, int], list]


def _default_search(session_key: str) -> SearchFn:
    """默认 search 回调：绑 copilot_schema.oneshot。import 推迟到真正搜索时（惰性），
    保持模块离线可测 —— 未调用则不碰 splunk。"""
    def _run(spl, count=0):
        import copilot_schema
        return copilot_schema.oneshot(session_key, spl, count)
    return _run


def _host_of(row: dict[str, Any], fm: FieldMap) -> str:
    """从一行结果里取 host：优先 fm.host_field，再试常见别名。取不到返回 ""。"""
    for key in (fm.host_field, *_HOST_ALIASES):
        v = row.get(key)
        if v:
            return str(v)
    return ""


def group_rows_by_host(rows: list[dict[str, Any]], fm: FieldMap) -> dict[str, list[dict[str, Any]]]:
    """把一条规则跑出的全部行按 host 分组。无法定位 host 的行丢弃（不能张冠李戴地判定）。"""
    out: dict[str, list[dict[str, Any]]] = {}
    for r in rows or []:
        h = _host_of(r, fm)
        if not h:
            continue
        out.setdefault(h, []).append(r)
    return out


def list_hosts(search: SearchFn, fm: Optional[FieldMap] = None) -> list[str]:
    """枚举上报过数据的主机。search 不可达 → 空表（引擎可退到显式主机列表）。"""
    fm = fm or detect()
    try:
        rows = search(build_hosts_spl(fm), 0)
    except Exception as e:  # noqa: BLE001
        logger.warning("baseline_list_hosts_failed", extra={"error": str(e)})
        return []
    hosts = []
    for r in rows or []:
        h = _host_of(r, fm)
        if h:
            hosts.append(h)
    # 去重保序
    seen: set[str] = set()
    return [h for h in hosts if not (h in seen or seen.add(h))]


def fetch_rule_rows(search: SearchFn, collect_query: str,
                    fm: Optional[FieldMap] = None,
                    host: Optional[str] = None) -> dict[str, list[dict[str, Any]]]:
    """跑一条规则的 collect SPL，返回 {host: 结果行[]}。host 非空则只查该主机。

    取数异常向上抛（引擎逐规则 try/except → error verdict，不中断整轮）。
    """
    fm = fm or detect()
    q = (collect_query or "").strip()
    if not q:
        return {}
    require_read_only(q)  # again at run time: rules stored before the check existed
    spl = scope_to_host(q, host, fm) if host else q
    rows = search(spl, 0)
    grouped = group_rows_by_host(rows, fm)
    if host:
        # 单机模式：即便 collect 未投出 host 字段（无法分组），也把结果归到该 host。
        if not grouped and rows:
            return {host: list(rows)}
        return {host: grouped.get(host, [])}
    return grouped


def fetch_rows(search: SearchFn, collect_query: str, host: str,
               fm: Optional[FieldMap] = None) -> list[dict[str, Any]]:
    """取某主机某规则的结果行（Elastic result_reader.fetch_rows 的同名便捷入口）。"""
    return fetch_rule_rows(search, collect_query, fm=fm, host=host).get(host, [])


# ============================================================================
# 离线自检
# ============================================================================
def demo() -> None:
    fm = detect()
    assert fm.host_field == "dest" and fm.source == "default"

    # env override
    os.environ[_ENV_HOST] = "host"
    fm2 = detect()
    assert fm2.host_field == "host" and fm2.source == "env"
    del os.environ[_ENV_HOST]

    # spl_quote 防注入
    assert spl_quote('a"b\\c') == 'a\\"b\\\\c'
    assert scope_to_host("| tstats count by dest", 'h"1', fm) == '| tstats count by dest | search dest="h\\"1"'

    # _host_of 别名容忍
    assert _host_of({"dest": "d1"}, fm) == "d1"
    assert _host_of({"Endpoint.dest": "e1"}, fm) == "e1"     # 别名
    assert _host_of({"nope": "x"}, fm) == ""

    # 分组：无 host 的行丢弃
    grouped = group_rows_by_host(
        [{"dest": "h1", "v": "on"}, {"dest": "h1", "v": "x"}, {"dest": "h2", "v": "off"}, {"junk": 1}], fm)
    assert grouped == {"h1": [{"dest": "h1", "v": "on"}, {"dest": "h1", "v": "x"}], "h2": [{"dest": "h2", "v": "off"}]}

    # 注入 fake search
    def fake_search(spl: str, count: int = 0) -> list:
        if "tstats count from datamodel=Endpoint.Processes" in spl and "by Processes.dest" in spl:
            return [{"dest": "h1"}, {"dest": "h2"}, {"dest": "h1"}]   # 含重复
        if spl.strip() == "search COLLECT":
            return [{"dest": "h1", "v": "1"}, {"dest": "h2", "v": "0"}]
        if 'search dest="h1"' in spl:
            return [{"dest": "h1", "v": "1"}]
        return []

    assert list_hosts(fake_search, fm) == ["h1", "h2"]                # 去重保序
    assert fetch_rule_rows(fake_search, "search COLLECT", fm) == {"h1": [{"dest": "h1", "v": "1"}], "h2": [{"dest": "h2", "v": "0"}]}
    assert fetch_rows(fake_search, "search COLLECT", "h1", fm) == [{"dest": "h1", "v": "1"}]
    assert fetch_rule_rows(fake_search, "search COLLECT", fm, host="h1") == {"h1": [{"dest": "h1", "v": "1"}]}
    assert fetch_rule_rows(fake_search, "", fm) == {}                 # 空 collect
    # search 不可达 → list_hosts 空表
    def boom(spl, count=0):
        raise RuntimeError("no splunk")
    assert list_hosts(boom, fm) == []

    print("copilot_baseline_data self-check OK")


if __name__ == "__main__":
    demo()
