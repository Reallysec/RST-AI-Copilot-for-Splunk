# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""一键演示数据（首页引导清单第 ④ 步）。

装完 App 的空实例只有 `_internal`，每一页都是空态，NL→SPL 回「未发现数据源」——
用户还没看到产品长什么样就走了。这里把走查用的种子产品化：一个专用索引
`rst_copilot_demo`（`[onboarding] demo_index`）里灌三种数据，外加一张资产
lookup 和两条示例检测规则，全部带 `rst_copilot_demo` 前缀，`remove()` 按前缀
整体拆掉，不碰客户自己的东西。

    events(now, seed)   纯函数：生成 (sourcetype, line) 列表，seed 固定 → 可复现
    run(session_key)    建索引 → 写事件（receivers/simple）→ outputlookup → 两条 saved search
    remove(session_key) 删 saved search / lookup 文件 / 索引
    status(session_key) 索引是否存在 + 事件数

只用 splunkd REST：`data/indexes`、`receivers/simple`、`saved/searches`、
`data/lookup-table-files`；oneshot 只跑 `| makeresults … | outputlookup`。
"""
from __future__ import annotations

import json
import random
import time
import urllib.parse

import splunk.rest as rest

APP_NAME = "rst_splunk_ai_copilot"
DEMO_INDEX = "rst_copilot_demo"
LOOKUP_NAME = "rst_copilot_demo_assets.csv"
RULE_PREFIX = "RST Copilot Demo - "
HOST = "log-collector-01"

_RULES = [
    ("Brute Force Access Behavior Detected", "high"), ("Excessive Failed Logins", "medium"),
    ("Malware Detected on Host", "critical"), ("Unusual Outbound Traffic Volume", "medium"),
    ("Privileged Account Used Outside Hours", "high"), ("New Local Admin Account Created", "low"),
    ("Suspicious PowerShell Command Line", "high"), ("Port Scan Detected", "informational"),
]
_HOSTS = ["web-01", "db-02", "dc-01", "hr-laptop-7", "jump-03"]
_USERS = ["alice", "bob", "svc_backup", "admin", "carol"]
_ASSETS = [
    ("web-01", "10.0.1.11", "Web Frontend", "ops-web", "medium"),
    ("db-02", "10.0.2.12", "Orders DB", "dba", "high"),
    ("dc-01", "10.0.0.5", "Domain Controller", "it-core", "critical"),
    ("hr-laptop-7", "10.0.9.77", "HR Laptop", "hr", "low"),
    ("jump-03", "10.0.3.3", "Jump Host", "it-core", "high"),
]

# Saved searches that the demo data lights up. Kept to `search` + description so
# a Free-license splunkd (no alert.* keys) accepts them; deploy adds the rest.
_DEMO_RULES = [
    (RULE_PREFIX + "SSH Brute Force",
     f'index={DEMO_INDEX} sourcetype=linux_secure "Failed password" | stats count by src | where count > 20',
     "MITRE: T1110.001 Brute Force: Password Guessing"),
    (RULE_PREFIX + "Critical Notables",
     f'index={DEMO_INDEX} sourcetype=rst:notable urgency=critical | stats count by rule_name dest',
     "MITRE: T1204 User Execution"),
]


def _ts(t: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + "+00:00"


def events(now: int | None = None, seed: int = 11) -> list[tuple[str, str]]:
    """Deterministic demo events over the last 24h: 60 notable-shaped, 240 sshd,
    100 pan:traffic. Timestamps lead each line so Splunk parses `_time`."""
    now = int(now or time.time())
    rnd = random.Random(seed)
    out: list[tuple[str, str]] = []
    for i in range(60):
        rule, urg = rnd.choice(_RULES)
        t = now - rnd.randint(60, 86000)
        out.append(("rst:notable",
                    f'{_ts(t)} rule_name="{rule}" search_name="ESCU - {rule} - Rule" urgency={urg} '
                    f'status=new dest={rnd.choice(_HOSTS)} src=10.0.{rnd.randint(0, 9)}.{rnd.randint(2, 250)} '
                    f'user={rnd.choice(_USERS)} event_id={t:x}{i:02d}'))
    for _ in range(240):
        t = now - rnd.randint(60, 86000)
        src = "10.0.0.5" if rnd.random() < 0.7 else f"10.0.{rnd.randint(0, 9)}.{rnd.randint(2, 250)}"
        host = rnd.choice(_HOSTS)
        if rnd.random() < 0.78:
            line = (f"{_ts(t)} {host} sshd[{rnd.randint(1000, 9999)}]: Failed password for "
                    f"{'invalid user ' if rnd.random() < 0.3 else ''}{rnd.choice(_USERS)} from {src} port {rnd.randint(1024, 65000)} ssh2")
        else:
            line = f"{_ts(t)} {host} sshd[{rnd.randint(1000, 9999)}]: Accepted publickey for {rnd.choice(_USERS)} from {src} port {rnd.randint(1024, 65000)} ssh2"
        out.append(("linux_secure", line))
    for _ in range(100):
        t = now - rnd.randint(60, 86000)
        out.append(("pan:traffic",
                    f"{_ts(t)} src={rnd.choice(_ASSETS)[1]} dest={rnd.randint(1, 223)}.{rnd.randint(0, 255)}.{rnd.randint(0, 255)}.{rnd.randint(1, 254)} "
                    f"dest_port={rnd.choice([443, 80, 53, 4444, 8443])} action={'allowed' if rnd.random() < 0.9 else 'denied'} "
                    f"bytes_out={rnd.randint(200, 900000)} app={rnd.choice(['ssl', 'web-browsing', 'dns', 'unknown-tcp'])}"))
    return out


# ---------------------------------------------------------------------------
def _req(session_key, path, method="GET", postargs=None, body=None, headers=None, raise_errors=True):
    kw = dict(sessionKey=session_key, method=method, raiseAllErrors=raise_errors)
    if postargs is not None:
        kw["postargs"] = postargs
    if body is not None:
        kw["jsonargs"] = body
    try:
        resp, content = rest.simpleRequest(path, **kw)
    except Exception as e:  # noqa: BLE001
        # splunk.rest raises on 404 even with raiseAllErrors=False (ResourceNotFound);
        # an absent index / lookup / saved search is a normal answer here, not an error.
        if raise_errors:
            raise
        code = getattr(e, "statusCode", None) or (404 if "404" in str(e) else 500)
        return _Status(int(code)), b""
    return resp, content


class _Status:
    def __init__(self, status):
        self.status = status


def _index_exists(session_key) -> bool:
    resp, _ = _req(session_key, f"/services/data/indexes/{DEMO_INDEX}?output_mode=json", raise_errors=False)
    return int(resp.status) == 200


def status(session_key) -> dict:
    exists = _index_exists(session_key)
    count = 0
    if exists:
        try:
            from copilot_schema import oneshot
            rows = oneshot(session_key, f"| tstats count where index={DEMO_INDEX}")
            count = int((rows[0] if rows else {}).get("count") or 0)
        except Exception:
            count = -1
    return {"index": DEMO_INDEX, "exists": exists, "events": count, "lookup": LOOKUP_NAME,
            "rules": [r[0] for r in _DEMO_RULES]}


def run(session_key) -> dict:
    """Idempotent: re-running adds nothing when the index already has events."""
    st = status(session_key)
    if st["exists"] and st["events"] > 0:
        return {**st, "seeded": False}
    if not st["exists"]:
        _req(session_key, "/services/data/indexes", method="POST", postargs={"name": DEMO_INDEX})
    by_st: dict[str, list[str]] = {}
    for st_name, line in events():
        by_st.setdefault(st_name, []).append(line)
    total = 0
    for st_name, lines in by_st.items():
        qs = urllib.parse.urlencode({"index": DEMO_INDEX, "sourcetype": st_name, "host": HOST})
        rest.simpleRequest(f"/services/receivers/simple?{qs}", sessionKey=session_key, method="POST",
                           jsonargs="\n".join(lines), raiseAllErrors=True)
        total += len(lines)
    # Asset lookup via outputlookup — the only way to create a lookup file over
    # REST without a file on the server's disk.
    from copilot_schema import oneshot
    rows = " ".join(
        f'| append [| makeresults | eval host="{h}", ip="{ip}", description="{d}", owner="{o}", priority="{p}"]'
        for h, ip, d, o, p in _ASSETS)
    oneshot(session_key, f'| makeresults | eval host="" {rows} | where host!="" | fields host ip description owner priority '
                         f'| outputlookup {LOOKUP_NAME}')
    for name, spl, desc in _DEMO_RULES:
        _req(session_key, f"/servicesNS/nobody/{APP_NAME}/saved/searches", method="POST",
             postargs={"name": name, "search": spl, "description": desc, "is_scheduled": "0"}, raise_errors=False)
    return {**status(session_key), "seeded": True, "written": total}


def remove(session_key) -> dict:
    removed = {"rules": 0, "lookup": False, "index": False}
    for name, _spl, _d in _DEMO_RULES:
        resp, _ = _req(session_key, f"/servicesNS/nobody/{APP_NAME}/saved/searches/{urllib.parse.quote(name, safe='')}",
                       method="DELETE", raise_errors=False)
        removed["rules"] += 1 if int(resp.status) == 200 else 0
    resp, _ = _req(session_key, f"/servicesNS/nobody/{APP_NAME}/data/lookup-table-files/{LOOKUP_NAME}",
                   method="DELETE", raise_errors=False)
    removed["lookup"] = int(resp.status) == 200
    if _index_exists(session_key):
        resp, _ = _req(session_key, f"/services/data/indexes/{DEMO_INDEX}", method="DELETE", raise_errors=False)
        removed["index"] = int(resp.status) in (200, 201, 202)
    return removed


def demo():
    ev = events(now=1_800_000_000, seed=11)
    assert len(ev) == 400
    assert ev == events(now=1_800_000_000, seed=11), "not deterministic"
    kinds = {s for s, _ in ev}
    assert kinds == {"rst:notable", "linux_secure", "pan:traffic"}
    failed = sum(1 for s, l in ev if s == "linux_secure" and "Failed password" in l)
    assert 150 < failed < 240, failed
    assert all(l[:4] == "2027" for _, l in ev), "timestamp must lead each line"
    assert all(n.startswith(RULE_PREFIX) for n, _, _ in _DEMO_RULES)
    print(json.dumps({"events": len(ev), "failed_logins": failed, "rules": len(_DEMO_RULES)}))


if __name__ == "__main__":
    demo()
