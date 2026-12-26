# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""在线更新：从 GitHub Release 取签名清单，一键下载、安装、重启。
/servicesNS/-/rst_splunk_ai_copilot/admin/copilot_update

GET  [check=0]      -> status: current, variant, offer | check_error, job, blocked
                       (check=0 skips the GitHub round trip, for polling a running job)
GET  view=history   -> history: the last updates with their notes, and the notice
                       to show administrators after an update (no GitHub round trip)
POST op=ack to=     -> hide that notice for every administrator
POST op=download    -> start the background download + backup (copilot_update.run_job)
POST op=install     -> install the staged .spl with the admin's own session
POST op=restart     -> restart splunkd so the new version loads

All admin. [update] enabled = 0 (the Splunkbase package; anything but an
explicit yes, see update_enabled) turns all of it off:
GET reports blocked=splunkbase without checking, POST answers update_disabled.
The history and op=ack still work there: the notes ship in the package.
Splunk Cloud and search head cluster members are blocked: Cloud does
not allow installing apps from a file, and SHC members get apps from the deployer.
"""
from __future__ import annotations

import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import splunk.admin as admin
import splunk.entity as entity
import splunk.rest as rest

import copilot_audit
import copilot_base
import copilot_release_notes as rn
import copilot_update as up
from copilot_api_errors import ApiError
from copilot_coded import MESSAGES, coded_fields
from copilot_kvstore import KVStore

logger = logging.getLogger(__name__)
APP = copilot_base.APP_NAME


def update_enabled(conf: dict) -> bool:
    """[update] enabled: only an explicit yes turns the updater on.

    default/copilot.conf ships enabled = 1; the Splunkbase package ships 0
    (Splunkbase delivers its updates, so nothing may come from GitHub). A
    missing key, a typo or a failed conf lookup reads as off: a broken
    Splunkbase install must never start pulling packages from GitHub.
    """
    return str(conf.get("enabled") or "").strip().lower() in ("1", "true", "yes", "on")


class CopilotUpdateHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for a in ("op", "check", "view", "to"):
            self.supportedArgs.addOptArg(a)

    def _arg(self, key, default=""):
        vals = self.callerArgs.data.get(key) if self.callerArgs and self.callerArgs.data else None
        v = vals[0] if vals else None
        return v.strip() if isinstance(v, str) and v.strip() else default

    def _user(self):
        return getattr(self, "userName", None) or "unknown"

    def _conf(self) -> dict:
        try:
            return dict(entity.getEntity("configs/conf-copilot", "update", namespace=APP, owner="nobody",
                                         sessionKey=self.getSessionKey()))
        except Exception as e:  # noqa: BLE001 — public Releases; _disabled() fails closed
            logger.warning("[update] conf lookup failed: %s", e)
            return {}

    def _base(self) -> str:
        return str(self._conf().get("release_base_url") or "").strip() or up.DEFAULT_BASE

    def _disabled(self) -> bool:
        return not update_enabled(self._conf())

    def _server_info(self) -> dict:
        try:
            return dict(entity.getEntity("/server", "info", namespace=APP, owner="nobody",
                                         sessionKey=self.getSessionKey()))
        except Exception as e:  # noqa: BLE001 — unknown platform: let the install itself decide
            logger.warning("server/info lookup failed: %s", e)
            return {}

    def _blocked(self, info: dict) -> str | None:
        if self._disabled():
            return "splunkbase"
        roles = info.get("server_roles") or []
        roles = roles if isinstance(roles, list) else [roles]
        if str(info.get("instance_type") or "").lower() == "cloud":
            return "cloud"
        if "shc_member" in roles:
            return "shc"
        return None

    def _status(self, check=True) -> dict:
        info = self._server_info()
        job = up.read_state()
        # app.conf on disk is the NEW version as soon as apps/local has run, but
        # splunkd keeps running the old code until it restarts. So an install
        # stays pending (and the card keeps showing the old version + the
        # restart button) until splunkd's startup_time moves past the install.
        cur = up.current_version()
        if job and job.get("phase") == "installed":
            if str(info.get("startup_time") or "") != str(job.get("boot") or ""):
                job = None
            else:
                cur = job.get("from_version") or cur
        blocked = self._blocked(info)
        if blocked == "splunkbase":
            # a job left over from a GitHub install (state lives outside the app
            # dir) has nothing to resume here; don't show its error or progress
            job = None
        if job:
            job = {k: v for k, v in job.items() if k != "notes"}  # the card polls this; offer has them
        out = {"current": cur, "variant": up.variant(), "blocked": blocked, "job": job,
               "offer": None, "check_error": None}
        if check and out["blocked"] != "splunkbase":
            try:
                out["offer"] = up.check(self._base())
            except Exception as e:  # noqa: BLE001
                if not isinstance(e, ValueError):
                    logger.exception("update check failed")
                f = coded_fields(e, fallback_code="update_internal_error")
                out["check_error"] = f["error"]
                out["check_error_code"] = f.get("error_code")
                out["check_error_params"] = f.get("error_params")
        return out

    def _history(self) -> dict:
        info = self._server_info()
        job = up.read_state()
        cur = rn.running_version(up.current_version(), job, str(info.get("startup_time") or ""))
        log = rn.sync(KVStore(self.getSessionKey()), cur, job,
                      rollbacks="shc_member" not in (info.get("server_roles") or []))
        return rn.view(log, rn.bundled(), cur)

    def _emit(self, confInfo, status: dict):
        confInfo["result"].append("status", json.dumps(status, ensure_ascii=False))

    def handleList(self, confInfo):
        try:
            self._require_capability(copilot_base.CAP_ADMIN)
            if self._arg("view") == "history":
                confInfo["result"].append("history", json.dumps(self._history(), ensure_ascii=False))
                return
            self._emit(confInfo, self._status(check=self._arg("check", "1") != "0"))
        except admin.AdminManagerException:
            raise
        except Exception:
            logger.exception("copilot_update status error")
            raise ApiError("internal_error_logged")

    def handleCreate(self, confInfo):
        try:
            self._require_capability(copilot_base.CAP_ADMIN)
            op = self._arg("op")
            if op == "ack":
                rn.acknowledge(KVStore(self.getSessionKey()), self._arg("to"))
                confInfo["result"].append("ok", "true")
                return
            if self._disabled():
                raise ApiError("update_disabled")
            if op in ("download", "install"):
                blocked = self._blocked(self._server_info())
                if blocked:
                    raise ApiError("update_unsupported", reason=blocked)
            if op == "download":
                if up.is_running(up.read_state()):
                    raise ApiError.wrapping("update_failed", "update_job_running")
                up.start_job(self._base(), self._user())
                copilot_audit.record("app_update_download", self._user(), from_version=up.current_version())
                self._emit(confInfo, self._status(check=False))
            elif op == "install":
                self._install()
                self._emit(confInfo, self._status(check=False))
            elif op == "restart":
                copilot_audit.record("app_update_restart", self._user(), version=up.current_version())
                try:
                    rest.simpleRequest("/services/server/control/restart", sessionKey=self.getSessionKey(),
                                       method="POST", raiseAllErrors=True)
                except Exception as e:  # noqa: BLE001 — splunkd may drop the socket as it goes down
                    if "403" in str(e) or "Forbidden" in str(e):
                        raise ApiError("forbidden", capability="restart_splunkd")
                    logger.info("restart request ended with %s (expected while splunkd stops)", e)
                self._emit(confInfo, {"restarting": True})
            else:
                raise admin.ArgValidationException(f"unknown op: {op}")
        except (admin.ArgValidationException, admin.AdminManagerException):
            raise
        except Exception:
            logger.exception("copilot_update %s error", self._arg("op"))
            raise ApiError("internal_error_logged")

    def _install(self):
        s = up.read_state()
        try:
            path = up.ready_package(s)
        except ValueError as e:
            raise ApiError("update_failed", reason=str(e))
        try:
            rest.simpleRequest("/services/apps/local", sessionKey=self.getSessionKey(), method="POST",
                               postargs={"name": path, "filename": "true", "update": "true"},
                               raiseAllErrors=True)
        except Exception as e:  # noqa: BLE001
            logger.exception("apps/local install failed")
            if "403" in str(e) or "Forbidden" in str(e):
                raise ApiError("forbidden", capability="install_apps")
            up.write_state(**{**s, "phase": "failed", "error": MESSAGES["update_install_failed"].format(reason=e),
                              "error_code": "update_install_failed", "error_params": {"reason": str(e)}})
            raise ApiError.wrapping("update_failed", "update_install_failed", reason=str(e))
        os.remove(path)
        up.prune_install_leftovers()
        up.write_state(**{**s, "phase": "installed", "package": None,
                          "boot": str(self._server_info().get("startup_time") or "")})
        copilot_audit.record("app_update_installed", self._user(), version=s.get("version"),
                             backup=s.get("backup"))


if __name__ == "__main__":
    admin.init(CopilotUpdateHandler, admin.CONTEXT_NONE)
