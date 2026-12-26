# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Release notes and the update history shown on the version card.

Notes: docs/RELEASE-NOTES.md (English) and docs/RELEASE-NOTES.zh.md (Chinese)
ship in the package and are the single source: the same sections go into the
signed update manifest (scripts/build_manifest.py) and the GitHub Release body
(scripts/release_notes.sh). They are readable offline.

History: one KV document per install (collection copilot_state, a kind users
cannot write). sync() compares the version that runs now with the last one it
saw, so an update made outside the app (Manage Apps, the CLI, a deployer) is
recorded too. The tick and the update endpoint both call it.
"""
from __future__ import annotations

import json
import os
import re
import time

APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = {"notes_en": "RELEASE-NOTES.md", "notes_zh": "RELEASE-NOTES.zh.md"}
KEYS = ("version", "published_at", "notes_zh", "notes_en")
MAX_NOTE = 40_000  # characters per version and language

COLLECTION = "copilot_state"
KIND = "update_log"
DOC_KEY = "update_log"
KEEP = 3

_VERSION = re.compile(r"\d+(?:\.\d+){1,3}")
_HEADING = re.compile(r"^## (\d+(?:\.\d+){1,3}) — (\d{4}-\d{2}-\d{2})[ \t]*$", re.M)


def _ver(v) -> tuple:
    return tuple(int(x) for x in v.split(".")) if isinstance(v, str) and _VERSION.fullmatch(v) else ()


# ------------------------------------------------------------------- notes --
def parse(text: str) -> dict:
    """{version: (date, body)} from the '## <version> — <date>' sections."""
    text = text.replace("\r\n", "\n")
    heads = list(_HEADING.finditer(text))
    out = {}
    for i, m in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        body = re.split(r"^---[ \t]*$", text[m.end():end], maxsplit=1, flags=re.M)[0]
        out[m.group(1)] = (m.group(2), body.strip())
    return out


def bundled(docs_dir: str | None = None) -> list:
    """The notes shipped with this build, newest first."""
    rows: dict = {}
    for field, name in FILES.items():
        try:
            with open(os.path.join(docs_dir or os.path.join(APP_DIR, "docs"), name), encoding="utf-8") as f:
                sections = parse(f.read())
        except OSError:
            continue
        for ver, (day, body) in sections.items():
            row = rows.setdefault(ver, {"version": ver, "published_at": f"{day}T00:00:00Z",
                                        "notes_zh": "", "notes_en": ""})
            row[field] = body
    return sorted(rows.values(), key=lambda r: _ver(r["version"]), reverse=True)


def clean(raw) -> list:
    """The manifest's release_notes, reduced to well-formed rows, newest first.
    Bad rows are dropped: missing notes never block an update."""
    rows = {}
    for r in raw if isinstance(raw, list) else []:
        if not isinstance(r, dict) or not _ver(r.get("version")):
            continue
        row = {k: r[k][:MAX_NOTE] if isinstance(r.get(k), str) else "" for k in KEYS}
        if row["notes_zh"].strip() or row["notes_en"].strip():
            rows.setdefault(row["version"], row)
    return sorted(rows.values(), key=lambda r: _ver(r["version"]), reverse=True)


def between(notes: list, after: str, upto: str) -> list:
    """Notes of every version in (after, upto]."""
    lo, hi = _ver(after), _ver(upto)
    return [r for r in notes if lo < _ver(r["version"]) <= hi] if lo and hi else []


# ----------------------------------------------------------------- history --
def _record(log: dict, **rec) -> None:
    log["records"] = ([rec] + log.get("records", []))[:KEEP]


def advance(log: dict | None, current: str, job: dict | None, now: float, rollbacks: bool = True) -> dict:
    """The log after seeing `current` running with `job` as the updater's state.

    The first sight only sets the baseline: a new install, or the update that
    brought this feature, has no history to show and none is made up.

    rollbacks=False (search head cluster members, which share this document):
    during a rolling update some members still run the old version, which must
    not read as a rollback.
    """
    job = job or {}
    job_id = job.get("started_at")
    if not log or not _ver(log.get("version")):
        # A job still under way (or installed and waiting for the restart, so the
        # version it started from still runs) is recorded when it ends. Any other
        # is a leftover of an earlier update.
        done = job.get("phase") == "failed" or (
            job.get("phase") == "installed" and job.get("from_version") != current)
        return {"version": current, "job": job_id if done else None, "records": [], "notice": None}
    log = {**log, "records": list(log.get("records") or [])}
    last = log["version"]
    fresh = job_id is not None and job_id != log.get("job")

    # A failed check never got to a version; it is not an update.
    if fresh and job.get("phase") == "failed" and _ver(job.get("version")):
        log["job"] = job_id
        _record(log, **{"from": last, "to": job["version"], "at": job.get("updated_at") or now,
                        "result": "failed", "user": str(job.get("user") or ""), "method": "online",
                        "error": str(job.get("error") or ""), "error_code": job.get("error_code"),
                        "error_params": job.get("error_params"), "notes": clean(job.get("notes"))})
    if not _ver(current) or _ver(current) == _ver(last) or (not rollbacks and _ver(current) < _ver(last)):
        return log

    online = fresh and job.get("phase") == "installed" and job.get("version") == current
    up = _ver(current) > _ver(last)
    _record(log, **{"from": last, "to": current, "at": (job.get("updated_at") if online else None) or now,
                    "result": "success" if up else "rolled_back",
                    "user": str(job.get("user") or "") if online else "",
                    "method": "online" if online else "package"})
    if fresh and job.get("phase") == "installed":
        log["job"] = job_id  # used up, also when another version was installed over it
    log["version"] = current
    # Updates nobody has read yet add up to one notice; a rollback withdraws it.
    log["notice"] = {"from": (log.get("notice") or {}).get("from") or last, "to": current} if up else None
    return log


def sync(kv, current: str, job: dict | None, rollbacks: bool = True) -> dict:
    """Load the log, bring it up to date, save it when it changed."""
    old = _load(kv)
    new = advance(old, current, job, time.time(), rollbacks)
    if new != old:
        _save(kv, new)
    return new


def acknowledge(kv, to: str) -> dict:
    """Any administrator's "Got it" hides the notice for all of them. `to` is
    the version they read about: a newer update's notice stays."""
    log = _load(kv) or {}
    if log.get("notice") and log["notice"].get("to") == to:
        log = {**log, "notice": None}
        _save(kv, log)
    return log


def _load(kv) -> dict | None:
    try:
        return json.loads((kv.get(COLLECTION, DOC_KEY) or {}).get("value") or "null")
    except ValueError:
        return None


def _save(kv, log: dict) -> None:
    kv.upsert(COLLECTION, DOC_KEY, {"user": "", "kind": KIND, "key": DOC_KEY,
                                    "value": json.dumps(log, ensure_ascii=False),
                                    "updated_at": time.time()})


def view(log: dict, notes: list, current: str) -> dict:
    """What the page shows: up to three updates with their notes, or (no update
    recorded yet) the notes of this version and the two before it."""
    records = [{**r, "notes": between(notes, r["from"], r["to"]) or r.get("notes") or []}
               for r in log.get("records") or []]
    notice = log.get("notice")
    cur = _ver(current)
    return {
        "records": records,
        "recent": [] if records else [n for n in notes if _ver(n["version"]) <= cur][:KEEP],
        "notice": {**notice, "notes": between(notes, notice["from"], notice["to"])} if notice else None,
    }


def running_version(disk: str, job: dict | None, startup_time: str) -> str:
    """app.conf is the new version as soon as the package is installed, but
    splunkd runs the old code until it restarts."""
    if job and job.get("phase") == "installed" and startup_time == str(job.get("boot") or ""):
        return str(job.get("from_version") or disk)
    return disk


def tick(kv, session_key: str) -> None:
    import copilot_update as up
    import splunk.entity as entity
    info = entity.getEntity("/server", "info", namespace=up.APP_ID, owner="nobody", sessionKey=session_key)
    job = up.read_state()
    sync(kv, running_version(up.current_version(), job, str(info.get("startup_time") or "")), job,
         rollbacks="shc_member" not in (info.get("server_roles") or []))
