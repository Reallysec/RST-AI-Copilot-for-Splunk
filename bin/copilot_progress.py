# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Ephemeral generation-progress channel — lets the browser poll REAL
server-side phases while a (buffered) admin_external generate request runs.

True token streaming is impossible through admin_external: the handler returns a
buffered confInfo, and the LLM output is a structured JSON object (half a JSON
blob is not renderable), so there is nothing useful to stream token-by-token.
What IS useful is the sequence of real phases the server actually reached —
"probing data", "validating query", etc. The generate request and the agentic
tools.py subprocess append phase events to a per-request JSONL file whose path
is derived deterministically from a client-supplied request_id; a separate,
lightweight poll endpoint reads it back.

This works within a single Splunk instance — the generate handler, the poll
handler, and the tool subprocess all share the host filesystem. ponytail:
file-local. In a search-head cluster the poll may land on another member and
see nothing; the frontend then just falls back to its elapsed-time indicator.
Upgrade path if SHC live-progress ever matters: back this with a
copilot_progress KV collection (KV is SHC-replicated) keyed by request_id.

Pure/stdlib only (no Splunk import), so `python copilot_progress.py` self-checks
offline and the tool subprocess can import it with zero extra deps.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time

_PREFIX = "copilot_prog_"
_RID_RE = re.compile(r"[^A-Za-z0-9_-]")
_MAX_EVENTS = 80

# Tool name -> user-facing phase (agentic engine emits these via tools.py).
TOOL_PHASE = {
    "list_indexes": "探查数据结构",
    "list_sourcetypes": "探查数据结构",
    "get_fields": "探查字段",
    "run_spl": "验证查询",
    "search_kb": "检索知识库",
    "lookup_asset": "关联资产上下文",
    "session_memory": "回顾历史会话",
    "threat_intel": "查询威胁情报",
}


def safe_rid(rid) -> str:
    """Sanitize a client-supplied request_id into a filesystem-safe token so it
    can never escape the temp dir (path traversal) or overflow a filename."""
    return _RID_RE.sub("", str(rid or ""))[:64]


def _base_dir() -> str:
    """A directory shared by ALL splunkd handler processes and the agent's tool
    subprocess. tempfile.gettempdir() is NOT safe here: splunkd resolves TMPDIR
    to a different path than an ad-hoc `splunk cmd python3`, so the writer and
    the poll reader would miss each other. $SPLUNK_HOME/var/run is stable across
    every process in the instance (and the tool subprocess inherits SPLUNK_HOME
    from copilot_agent); fall back to the OS temp dir only off-Splunk (tests)."""
    home = os.environ.get("SPLUNK_HOME")
    d = os.path.join(home, "var", "run", "copilot_progress") if home else tempfile.gettempdir()
    try:
        os.makedirs(d, exist_ok=True)
    except OSError:
        d = tempfile.gettempdir()
    return d


def path_for(rid) -> str | None:
    rid = safe_rid(rid)
    if not rid:
        return None
    return os.path.join(_base_dir(), f"{_PREFIX}{rid}.jsonl")


def emit(rid=None, phase="", detail="", *, done=False, path=None) -> None:
    """Append one phase event. Never raises — progress is decorative and must
    not break generation. `path` (env-supplied) wins over `rid` for the tool
    subprocess, which knows the file but not necessarily the raw id."""
    p = path or path_for(rid)
    if not p:
        return
    ev = {"t": round(time.time(), 3), "phase": str(phase), "detail": str(detail)[:200], "done": bool(done)}
    try:
        with open(p, "a", encoding="utf-8") as f:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    except OSError:
        pass


def emit_tool(path, tool, ok) -> None:
    """tools.py hook: map a tool call to a phase and append it (only on success —
    a refused/failed probe is noise for the user)."""
    if not path or not ok:
        return
    phase = TOOL_PHASE.get(tool)
    if phase:
        emit(path=path, phase=phase)


def read(rid, *, consume_on_done=True) -> dict:
    """Return {events, done}. Deletes the file once `done` is observed so it does
    not linger (the frontend stops polling on done)."""
    p = path_for(rid)
    if not p or not os.path.exists(p):
        return {"events": [], "done": False}
    events = []
    try:
        with open(p, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except ValueError:
                    pass
    except OSError:
        return {"events": [], "done": False}
    events = events[-_MAX_EVENTS:]
    done = any(e.get("done") for e in events)
    if done and consume_on_done:
        _unlink(p)
    return {"events": events, "done": done}


def cleanup(rid) -> None:
    _unlink(path_for(rid))


def sweep(max_age=600) -> int:
    """Remove stale progress files (a generate that died without finishing).
    Cheap enough to call from a tick job. Returns the count removed."""
    d = _base_dir()
    now = time.time()
    removed = 0
    try:
        names = os.listdir(d)
    except OSError:
        return 0
    for n in names:
        if not n.startswith(_PREFIX):
            continue
        fp = os.path.join(d, n)
        try:
            if now - os.path.getmtime(fp) > max_age:
                os.unlink(fp)
                removed += 1
        except OSError:
            pass
    return removed


def _unlink(p) -> None:
    if not p:
        return
    try:
        os.unlink(p)
    except OSError:
        pass


def demo():
    rid = "test-RID_123/../../evil"          # path-traversal attempt
    p = path_for(rid)
    assert p and "evil" in p and ".." not in os.path.basename(p)  # sanitized
    cleanup(rid)

    emit(rid, "理解意图")
    emit_tool(p, "get_fields", True)          # -> "探查字段"
    emit_tool(p, "run_spl", False)            # failed probe -> skipped (noise)
    emit_tool(p, "unknown_tool", True)        # no mapping -> skipped
    emit(rid, "生成 SPL")
    r = read(rid, consume_on_done=False)
    phases = [e["phase"] for e in r["events"]]
    assert phases == ["理解意图", "探查字段", "生成 SPL"], phases
    assert r["done"] is False

    # done marker consumes the file
    emit(rid, "完成", done=True)
    r2 = read(rid)
    assert r2["done"] is True
    assert read(rid)["events"] == []          # consumed

    # blank / empty rid is a no-op (never touches disk)
    assert path_for("") is None
    emit("", "x")  # must not raise

    # sweep removes an old file
    p2 = path_for("sweep-me")
    emit("sweep-me", "old")
    old = time.time() - 3600
    os.utime(p2, (old, old))
    assert sweep(max_age=600) >= 1
    assert not os.path.exists(p2)

    print("copilot_progress self-check OK")


if __name__ == "__main__":
    demo()
