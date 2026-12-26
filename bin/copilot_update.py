# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Online update: GitHub Releases, a signed manifest, one-click install.

Check    GET {base}/latest/download/update-manifest.token
         An RSA-PSS token in the licence format, signed with the release key
         (scripts/sign_release.sh), whose payload is
         {app_id, release_version, artifacts: [{kind, sha256, size}],
         release_notes: [{version, published_at, notes_zh, notes_en}]} with
         kind = spl-fallback | spl-selfcontained.
Download A background job (this file run as a script): a 25 MB download outlives
         Splunk Web's 30 s proxy timeout. It fetches the .spl for this build's
         variant, checks size + sha256 against the signed manifest, backs up the
         installed app and stops at phase "ready".
Install  The handler, synchronously: re-hash the staged .spl, POST
         services/apps/local update=true with the admin's own session. The
         session key never leaves splunkd's handler. Then the admin restarts.

Integrity rests on the signature alone: URLs (and [update] release_base_url)
are not trusted, so a mirror or a hijacked redirect can only fail the check.
No Splunk imports: the handler and the job share this module, and tests run it
off-Splunk.
"""
from __future__ import annotations

import configparser
import hashlib
import http.client
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import copilot_release_notes
from copilot_coded import CodedValueError, coded_fields

BIN = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(BIN, "lib"))
APP_DIR = os.path.dirname(BIN)
APP_ID = "rst_splunk_ai_copilot"
PKG = "RST-AI-Copilot-for-Splunk"  # .spl asset file stem; installed clients build URLs from it. Changed once in the rename hard cut (2.0.13 and earlier cannot update online past it); never change again
DEFAULT_BASE = "https://github.com/Reallysec/RST-AI-Copilot-for-Splunk/releases"
MANIFEST = "update-manifest.token"  # 2.0.25 and earlier read release-manifest.token, signed with the licence key
MAX_SPL = 200 * 1024 * 1024
RUNNING = ("downloading", "backing_up")
STALE_S = 15 * 60  # a running phase untouched this long = the job died

logger = logging.getLogger(__name__)


# ------------------------------------------------------------ this install --
def splunk_home() -> str:
    return os.environ.get("SPLUNK_HOME") or os.path.abspath(os.path.join(APP_DIR, "..", "..", ".."))


def state_dir() -> str:
    d = os.path.join(splunk_home(), "var", "run", APP_ID, "update")
    os.makedirs(d, exist_ok=True)
    return d


def current_version() -> str:
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.read(os.path.join(APP_DIR, "default", "app.conf"), encoding="utf-8")
    return cp.get("launcher", "version", fallback="").strip()


def variant() -> str:
    # The same marker release.yml asserts for the selfcontained build.
    ai = os.path.join(APP_DIR, "bin", "lib", "splunklib", "ai")
    return "selfcontained" if os.path.isdir(ai) else "fallback"


def parse_version(v: str) -> tuple:
    """'2.0.0' -> (2, 0, 0); '1.9.2-dev' -> (1, 9, 2); junk -> ()."""
    m = re.match(r"v?(\d+(?:\.\d+)*)", (v or "").strip())
    return tuple(int(x) for x in m.group(1).split(".")) if m else ()


# ----------------------------------------------------------------- manifest --
def _trusted_pems() -> list:
    from copilot_signed_token import RELEASE_PUBLIC_KEYS
    return list(RELEASE_PUBLIC_KEYS)


def verify_manifest(token: str, pems: list, var: str) -> dict:
    """Signature + shape. Returns {version, kind, sha256, size, notes}; raises ValueError."""
    from copilot_signed_token import SignedTokenError, verify_token
    try:
        m = verify_token(token.strip(), pems)
    except SignedTokenError as e:
        raise CodedValueError("update_manifest_bad_signature", reason=str(e))
    if m.get("app_id") != APP_ID:
        raise CodedValueError("update_manifest_wrong_app", app_id=repr(m.get("app_id")))
    ver = str(m.get("release_version") or "")
    if not parse_version(ver):
        raise CodedValueError("update_manifest_bad_version", version=repr(ver))
    kind = f"spl-{var}"
    art = next((a for a in m.get("artifacts") or [] if isinstance(a, dict) and a.get("kind") == kind), None)
    if not art:
        raise CodedValueError("update_manifest_no_package", kind=kind)
    sha, size = str(art.get("sha256") or "").lower(), art.get("size")
    if not re.fullmatch(r"[0-9a-f]{64}", sha) or not isinstance(size, int) or not 0 < size <= MAX_SPL:
        raise CodedValueError("update_manifest_bad_package")
    return {"version": ver, "kind": kind, "sha256": sha, "size": size,
            "notes": copilot_release_notes.clean(m.get("release_notes"))}


def spl_url(base: str, version: str, var: str) -> str:
    return f"{base.rstrip('/')}/download/v{version}/{PKG}-{version}-{var}.spl"


def _get(url: str, timeout: float, limit: int) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": f"{APP_ID}-updater"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise CodedValueError("update_response_too_large")
    return data


def check(base: str = DEFAULT_BASE) -> dict:
    """Latest release as seen from here: {version, newer, size, ...} or {none: True}.

    A 404 is not an error: the newest Release has no signed manifest yet, so
    there is nothing installable to offer.
    """
    try:
        token = _get(f"{base.rstrip('/')}/latest/download/{MANIFEST}", 15, 64 * 1024).decode("ascii")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"none": True}
        raise CodedValueError("update_check_http", status=e.code)
    except (urllib.error.URLError, OSError) as e:
        raise CodedValueError("update_source_unreachable", reason=str(getattr(e, "reason", e)))
    offer = verify_manifest(token, _trusted_pems(), variant())
    cur = current_version()
    offer["newer"] = parse_version(offer["version"]) > parse_version(cur)
    offer["notes"] = copilot_release_notes.between(offer["notes"], cur, offer["version"])
    return offer


# -------------------------------------------------------------------- state --
def _state_path() -> str:
    return os.path.join(state_dir(), "state.json")


def read_state() -> dict | None:
    try:
        with open(_state_path(), encoding="utf-8") as f:
            s = json.load(f)
    except (OSError, ValueError):
        return None
    if s.get("phase") in RUNNING and time.time() - float(s.get("updated_at") or 0) > STALE_S:
        s = {**s, "phase": "failed", "error": "更新任务中断（进程已退出），请重试"}
    return s


def write_state(**s) -> None:
    s["updated_at"] = time.time()
    tmp = _state_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(s, f, ensure_ascii=False)
    os.replace(tmp, _state_path())


def is_running(s: dict | None) -> bool:
    return bool(s) and s.get("phase") in RUNNING


# ---------------------------------------------------------------------- job --
def download(url: str, sha: str, size: int, dest: str, on_progress=None) -> None:
    h, n, part = hashlib.sha256(), 0, dest + ".part"
    req = urllib.request.Request(url, headers={"User-Agent": f"{APP_ID}-updater"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r, open(part, "wb") as f:
            while True:
                chunk = r.read(1024 * 1024)
                if not chunk:
                    break
                n += len(chunk)
                if n > size:
                    raise CodedValueError("update_download_oversize")
                h.update(chunk)
                f.write(chunk)
                if on_progress:
                    on_progress(n)
        if n != size or h.hexdigest() != sha:
            raise CodedValueError("update_download_mismatch")
        os.replace(part, dest)
    except urllib.error.HTTPError as e:
        raise CodedValueError("update_download_http", status=e.code) from None
    except urllib.error.URLError as e:
        raise CodedValueError("update_source_unreachable", reason=str(e.reason)) from None
    except (socket.timeout, TimeoutError, ConnectionError, http.client.HTTPException) as e:
        # Mid-body timeout/reset/truncation; local disk OSErrors stay update_internal_error.
        raise CodedValueError("update_source_unreachable", reason=str(e) or type(e).__name__) from None
    finally:
        if os.path.exists(part):
            os.remove(part)


def backup(version: str) -> str:
    """The installed app as an .spl, uploadable from Manage Apps to roll back.
    Only the newest backup is kept."""
    d = state_dir()
    out = os.path.join(d, f"backup-{APP_ID}-{version or 'unknown'}.spl")
    for n in os.listdir(d):
        if n.startswith("backup-"):
            os.remove(os.path.join(d, n))
    # Owner only: local/ is in it, with whatever the admin configured.
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as f, tarfile.open(fileobj=f, mode="w:gz") as t:
        t.add(APP_DIR, arcname=APP_ID,
              filter=lambda ti: None if "__pycache__" in ti.name.split("/") else ti)
    return out


def prune_install_leftovers() -> None:
    """apps/local update=true parks the previous default/ as default.old.<ts>/
    beside the new one, one per install, and would otherwise pile up (and bloat
    the next backup()). The backup .spl already holds the old version."""
    for n in os.listdir(APP_DIR):
        if n.startswith("default.old."):
            shutil.rmtree(os.path.join(APP_DIR, n), ignore_errors=True)

def run_job(base: str, user: str) -> None:
    common = {"user": user, "started_at": time.time(), "pid": os.getpid(),
              "from_version": current_version()}
    try:
        offer = check(base)
        if offer.get("none") or not offer.get("newer"):
            raise CodedValueError("update_nothing_newer")
        common["version"] = offer["version"]
        common["notes"] = offer["notes"]  # if it fails, the installed package has no notes for it
        write_state(phase="downloading", bytes=0, total=offer["size"], **common)
        dest = os.path.join(state_dir(), f"{PKG}-{offer['version']}-{variant()}.spl")
        last = [0.0]

        def progress(n):
            if time.time() - last[0] >= 1:
                last[0] = time.time()
                write_state(phase="downloading", bytes=n, total=offer["size"], **common)

        download(spl_url(base, offer["version"], variant()), offer["sha256"], offer["size"], dest, progress)
        write_state(phase="backing_up", **common)
        bak = backup(current_version())
        write_state(phase="ready", package=dest, sha256=offer["sha256"], backup=bak, **common)
    except Exception as e:  # noqa: BLE001 — every failure must land in state.json
        logger.exception("update job failed")
        write_state(phase="failed", **coded_fields(e, fallback_code="update_internal_error"), **common)


def ready_package(s: dict | None) -> str:
    """The staged .spl, re-hashed right before install; raises ValueError."""
    if not s or s.get("phase") != "ready":
        raise CodedValueError("update_nothing_staged")
    path = str(s.get("package") or "")
    if os.path.dirname(os.path.abspath(path)) != os.path.abspath(state_dir()) or not os.path.isfile(path):
        raise CodedValueError("update_package_missing")
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    if h.hexdigest() != s.get("sha256"):
        raise CodedValueError("update_package_tampered")
    return path


def start_job(base: str, user: str) -> None:
    """Run run_job detached from the (pooled, short-lived) handler process."""
    write_state(phase="downloading", bytes=0, total=0, user=user, started_at=time.time())
    flags = (subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS) if os.name == "nt" else 0
    p = subprocess.Popen([sys.executable, os.path.abspath(__file__)], stdin=subprocess.PIPE,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=os.name != "nt", creationflags=flags, close_fds=True)
    p.stdin.write(json.dumps({"base": base, "user": user}).encode())
    p.stdin.close()


if __name__ == "__main__":
    logging.basicConfig(
        filename=os.path.join(splunk_home(), "var", "log", "splunk", "rst_copilot_update.log"),
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    a = json.loads(sys.stdin.read())
    run_job(a["base"], a["user"])
