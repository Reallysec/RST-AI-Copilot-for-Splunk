# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""OS EOL catalog 同步器（带外网，opt-in，可跳过）。

从 endoflife.date 拉各发行版的 EOL 数据 → 经 copilot_baseline_eol.transform_payload
归一 → eol_bulk_upsert 写入 copilot_eol_catalog KV。判定期（engine）只读本地 catalog、
绝不触外网；这个脚本是唯一碰外网的一环，隔离在此，由管理员在有网的机器上手动跑：

  splunk cmd python3 eol_sync.py --auth admin:<password>
  splunk cmd python3 eol_sync.py --session-key <SK> --products ubuntu,rhel
  splunk cmd python3 eol_sync.py --auth admin:<pw> --dry-run   # 只拉+归一，不写 KV

零新依赖（urllib/ssl/argparse，stdlib）。airgapped 客户跳过它即可 —— OS EOL 规则会因
catalog 空而记 error，其余基线规则不受影响。

离线自检：`python eol_sync.py --selfcheck`（注入 fake fetch + fake KV，不碰网络）。
"""
from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable

sys.path.insert(0, os.path.dirname(__file__))

from copilot_baseline_eol import DEFAULT_PRODUCTS, transform_payload
from copilot_baseline_store import eol_bulk_upsert, eol_count

ENDOFLIFE_BASE = "https://endoflife.date/api"
DEFAULT_MGMT = "https://127.0.0.1:8089"

FetchFn = Callable[[str], list]


def product_url(product: str) -> str:
    """endoflife.date 产品 API url。product 走 urlquote 防路径注入。"""
    return f"{ENDOFLIFE_BASE}/{urllib.parse.quote(product, safe='')}.json"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---- 网络（仅 main 用；demo 注入 fake 绕开）---------------------------------

def _http_get_json(url: str, timeout: int = 30) -> Any:
    # endoflife.date 有有效证书 → 校验开（与 localhost mgmt 的自签不同）。
    req = urllib.request.Request(url, headers={"User-Agent": "rst-splunk-ai-copilot/eol_sync"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 — https, cert verified
        return json.load(r)


def _fetch_product(product: str) -> list:
    data = _http_get_json(product_url(product))
    if not isinstance(data, list):
        raise ValueError(f"{product}: 预期 JSON 数组，得到 {type(data).__name__}")
    return data


def _login(mgmt: str, user: str, password: str) -> str:
    """CLI 创建会话 → session key（localhost mgmt 自签证书 → 关校验）。"""
    body = urllib.parse.urlencode({"username": user, "password": password, "output_mode": "json"}).encode()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(mgmt.rstrip("/") + "/services/auth/login", data=body)
    with urllib.request.urlopen(req, context=ctx, timeout=30) as r:  # noqa: S310 — loopback mgmt
        key = json.load(r).get("sessionKey")
    if not key:
        raise RuntimeError("login 未返回 sessionKey（检查用户名/密码）")
    return key


# ---- 同步逻辑（纯，注入 fetch/kv → 离线可测）--------------------------------

def sync(products: list[str], fetch_fn: FetchFn, kv, synced_at: str, dry_run: bool = False) -> dict[str, Any]:
    """逐产品 fetch → transform → 汇总 → 一次 bulk_upsert。单产品失败不中断其余。"""
    report: dict[str, Any] = {"synced_at": synced_at, "products": {}, "errors": {}, "total_docs": 0, "written": 0}
    all_docs: list[dict[str, Any]] = []
    for p in products:
        try:
            payload = fetch_fn(p)
            docs = transform_payload(p, payload, synced_at)
            report["products"][p] = len(docs)
            all_docs.extend(docs)
        except Exception as e:  # noqa: BLE001 — 一个产品坏不该毁掉整轮
            report["errors"][p] = str(e)
    report["total_docs"] = len(all_docs)
    if not dry_run and all_docs:
        report["written"] = eol_bulk_upsert(kv, all_docs)
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Sync OS EOL data from endoflife.date into the copilot_eol_catalog KV.")
    ap.add_argument("--auth", help="admin:password（脚本自行登录换 session key）")
    ap.add_argument("--session-key", help="已有 Splunk session key（替代 --auth）")
    ap.add_argument("--mgmt", default=DEFAULT_MGMT, help=f"splunkd 管理 URI（默认 {DEFAULT_MGMT}）")
    ap.add_argument("--products", help="逗号分隔的产品 slug（默认内置常见发行版）")
    ap.add_argument("--dry-run", action="store_true", help="只拉+归一，不写 KV")
    args = ap.parse_args(argv)

    products = ([p.strip() for p in args.products.split(",") if p.strip()]
                if args.products else list(DEFAULT_PRODUCTS))

    sk = args.session_key
    if not sk:
        if not args.auth or ":" not in args.auth:
            ap.error("需要 --session-key 或 --auth user:password")
        user, pw = args.auth.split(":", 1)
        sk = _login(args.mgmt, user, pw)

    kv = None
    if not args.dry_run:
        from copilot_kvstore import KVStore
        kv = KVStore(sk)

    report = sync(products, _fetch_product, kv, _now_iso(), dry_run=args.dry_run)
    if not args.dry_run:
        report["catalog_total_after"] = eol_count(kv)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 1 if report["errors"] and report["total_docs"] == 0 else 0


# ---- 离线自检 --------------------------------------------------------------
def demo() -> None:
    assert product_url("ubuntu") == "https://endoflife.date/api/ubuntu.json"
    assert product_url("amazon-linux") == "https://endoflife.date/api/amazon-linux.json"
    assert product_url("a/b") == "https://endoflife.date/api/a%2Fb.json"   # 路径注入防护

    from copilot_baseline_store import _FakeKV, eol_lookup
    kv = _FakeKV()

    def fake_fetch(product: str) -> list:
        if product == "boom":
            raise RuntimeError("network down")
        return [{"cycle": "18.04", "eol": True, "latest": "18.04.6"},
                {"cycle": "22.04", "eol": "2027-04-01", "latest": "22.04.3"}]

    rep = sync(["ubuntu", "boom", "rhel"], fake_fetch, kv, "2026-07-12T00:00:00Z")
    assert rep["products"] == {"ubuntu": 2, "rhel": 2}, rep
    assert "boom" in rep["errors"], rep
    assert rep["total_docs"] == 4 and rep["written"] == 4, rep
    assert eol_lookup(kv, "ubuntu", "18.04")["eol_raw"] == "true"
    assert eol_lookup(kv, "rhel", "22.04")["eol_raw"] == "2027-04-01"

    # dry-run 不写
    kv2 = _FakeKV()
    rep2 = sync(["ubuntu"], fake_fetch, kv2, "t", dry_run=True)
    assert rep2["total_docs"] == 2 and rep2["written"] == 0
    assert eol_lookup(kv2, "ubuntu", "18.04") is None

    print("eol_sync self-check OK")


if __name__ == "__main__":
    if "--selfcheck" in sys.argv:
        demo()
    else:
        sys.exit(main())
