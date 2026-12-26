# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""数据接入助手 endpoint（P0-C）。
Exposed at /servicesNS/-/rst_splunk_ai_copilot/admin/copilot_onboard.

POST op=analyze   sample= | index= sourcetype=      启发式，无 LLM，无许可闸（copilot_write）
POST op=generate  sample= analysis= sourcetype=      LLM 出 spec → 渲染 props/transforms（许可 + 限流）
POST op=dryrun    index= sourcetype= spec=            只读 SPL 算抽取率 + CIM 校验（copilot_write）
POST op=apply     app= props= transforms=             写目标 app local/*.conf，先备份（copilot_admin）
POST op=rollback  app=                                用最新备份还原（copilot_admin）

apply / rollback 直接改目标 app 的文件，splunkd 不参与判权，所以还要求 admin_all_objects：
rst_copilot_admin 只继承 user，不能借此改别的 app；可写的键见 copilot_onboard.check_conf。

样本从 sourcetype 采样时取最近 50 条 `_raw`，脱敏后再进提示词；分析与生成的
纯逻辑都在 copilot_onboard.py（可单测），这里只做鉴权、取数、调 LLM、落盘。
"""

import json
import logging
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

import splunk.admin as admin
import splunk.entity as entity
import splunk.rest as rest

import copilot_base
import copilot_bootstrap
import copilot_onboard as ob
import copilot_psdecode
import copilot_router
from copilot_api_errors import ApiError
from copilot_audit import record as audit_record
from copilot_coded import CodedValueError
from copilot_config import agentic_tools_enabled, get_masking_mode, load_llm_config
from copilot_llm import LLMError
from copilot_masking import mask_doc, mask_text, resolve_mode
from copilot_prompts import ONBOARD_SYSTEM_PROMPT, build_onboard_prompt, resolve_language, with_language
from copilot_schema import is_safe_name, oneshot
from copilot_toolguard import is_read_only

logger = logging.getLogger(__name__)

APP_NAME = "rst_splunk_ai_copilot"
SAMPLE_ROWS = 50
TOOL_ADDENDUM = """

你可以调用只读工具：run_spl 在目标 sourcetype 上试 `| rex` 看匹配数，get_fields 看已有字段。
最多试 3 次，然后输出最终 JSON。"""


def _mask_sample(sample, mode):
    """A log sample bound for the model: -enc payloads swapped for a bare
    placeholder (the base64 hides values masking can't see), then masked per
    mode. Values are replaced in place, so the line layout props / regex
    generation reads stays intact."""
    if mode != "airgapped":
        sample = copilot_psdecode.strip_payloads(sample)
    return mask_text(sample, mode)


class CopilotOnboardHandler(copilot_base.CopilotBaseHandler):

    def setup(self):
        for a in ("op", "sample", "index", "sourcetype", "analysis", "spec", "app", "props",
                  "transforms", "sample_size", "lang", "masking_mode"):
            self.supportedArgs.addOptArg(a)

    def _arg(self, key, default=None):
        vals = self.callerArgs.data.get(key) if self.callerArgs and self.callerArgs.data else None
        v = vals[0] if vals else None
        return v if isinstance(v, str) and v.strip() else default

    def _json_arg(self, key) -> dict:
        raw = self._arg(key)
        if not raw:
            return {}
        try:
            v = json.loads(raw)
            return v if isinstance(v, dict) else {}
        except ValueError:
            raise admin.ArgValidationException(f"{key} must be JSON")

    # ------------------------------------------------------------------
    def handleList(self, confInfo):
        confInfo["result"].append("status", "ready")
        confInfo["result"].append("cim_models", json.dumps(sorted(ob.CIM_MIN_FIELDS)))

    def handleCreate(self, confInfo):
        op = self._arg("op", "analyze")
        try:
            self._gate_op(op, admin=("apply", "rollback"), write=("analyze", "generate", "dryrun"))
            if op in ("apply", "rollback"):
                self._require_capability("admin_all_objects")
            sk = self.getSessionKey()
            user = getattr(self, "userName", None)
            fn = {"analyze": self._analyze, "generate": self._generate, "dryrun": self._dryrun,
                  "apply": self._apply, "rollback": self._rollback}.get(op)
            if fn is None:
                raise admin.ArgValidationException(f"unknown op: {op}")
            fn(confInfo, sk, user)
        except (admin.ArgValidationException, admin.AdminManagerException):
            raise
        except Exception:
            logger.exception("copilot_onboard %s error", op)
            raise ApiError("internal_error_logged")

    def _conf(self, sk) -> dict:
        try:
            return dict(entity.getEntity("configs/conf-copilot", "onboard", namespace=APP_NAME,
                                         owner="nobody", sessionKey=sk))
        except Exception:  # noqa: BLE001 — stanza optional
            return {}

    def _conf_int(self, sk, key, default, lo, hi) -> int:
        try:
            return max(lo, min(int(str(self._conf(sk).get(key) or default)), hi))
        except (TypeError, ValueError):
            return default

    # ------------------------------------------------------------------
    def _index_st(self, required=True):
        index, st = self._arg("index"), self._arg("sourcetype")
        if required and not (index and st):
            raise admin.ArgValidationException("index and sourcetype are required")
        for v in (index, st):
            if v and not is_safe_name(v):
                raise admin.ArgValidationException(f"unsafe name: {v}")
        return index, st

    def _sample(self, sk, mask_mode):
        """粘贴的样本优先；否则从 index/sourcetype 采最近 SAMPLE_ROWS 条 _raw。"""
        sample = self._arg("sample")
        if sample:
            return sample[: ob.MAX_SAMPLE_CHARS], "paste"
        index, st = self._index_st(required=False)
        if not (index and st):
            raise admin.ArgValidationException("sample or index+sourcetype is required")
        n = self._conf_int(sk, "sample_rows", SAMPLE_ROWS, 5, 200)
        rows = oneshot(sk, f'search index="{index}" sourcetype="{st}" | head {n} | table _raw', count=n)
        sample = "\n".join(str(r.get("_raw") or "") for r in rows)
        if not sample.strip():
            raise ApiError("onboard_no_sample", index=index, sourcetype=st)
        return _mask_sample(sample, mask_mode), "sourcetype"

    def _mask_mode(self, sk):
        return resolve_mode(get_masking_mode(sk), request_mode=self._arg("masking_mode"))

    # ------------------------------------------------------------------
    def _analyze(self, confInfo, sk, user):
        t0 = time.time()
        sample, source = self._sample(sk, self._mask_mode(sk))
        a = ob.analyze(sample)
        confInfo["result"].append("analysis", json.dumps(a, ensure_ascii=False))
        confInfo["result"].append("sample", sample)
        confInfo["result"].append("sample_source", source)
        audit_record("onboard_analyze", user, format=a["format"], lines=a["line_count"],
                     sample_source=source, latency_ms=int((time.time() - t0) * 1000))

    def _generate(self, confInfo, sk, user):
        self._enforce_rate_limit()
        st = self._arg("sourcetype")
        if not st or not is_safe_name(st):
            raise admin.ArgValidationException("sourcetype is required")
        index = self._arg("index")
        mask_mode = self._mask_mode(sk)
        sample = self._arg("sample")
        if sample:
            # Pasted by the analyst (or the sample /analyze returned): it goes to
            # the model, so it is masked like a fetched one (idempotent on that).
            sample = _mask_sample(sample[: ob.MAX_SAMPLE_CHARS], mask_mode)
        else:
            sample, _src = self._sample(sk, mask_mode)
        analysis = self._json_arg("analysis") or ob.analyze(sample)
        cfg = load_llm_config(sk)
        tools_on = bool(index) and copilot_bootstrap.agentic_available() and agentic_tools_enabled("onboard")
        system_prompt = ONBOARD_SYSTEM_PROMPT + TOOL_ADDENDUM if tools_on else ONBOARD_SYSTEM_PROMPT
        system_prompt = with_language(system_prompt, resolve_language(cfg.get("response_language"), self._arg("lang")))
        # analysis may come from the raw paste (syslog host, timestamp prefix): masked too.
        user_prompt = build_onboard_prompt(sample, mask_doc(analysis, mask_mode), st, index,
                                           masked=mask_mode != "airgapped")
        t0 = time.time()
        try:
            result, engine, usage = copilot_router.chat_json(
                sk, system_prompt, user_prompt, cfg, max_tokens=6144, timeout_seconds=120,
                tools=tools_on, mask_mode=mask_mode, user_name=user)
        except LLMError as e:
            audit_record("onboard_generate", user, model=cfg.get("model"), sourcetype=st,
                         latency_ms=int((time.time() - t0) * 1000), refused=True, error=str(e)[:200])
            raise ApiError("llm_error", reason=str(e)[:200])
        spec = ob.normalize_spec(result, st)
        if analysis.get("format") == "csv" and not spec["format"]:
            spec["format"] = "csv"
        confInfo["result"].append("spec", json.dumps(spec, ensure_ascii=False))
        confInfo["result"].append("props_conf", ob.render_props(spec))
        confInfo["result"].append("transforms_conf", ob.render_transforms(spec))
        confInfo["result"].append("engine", engine or "")
        audit_record("onboard_generate", user, engine=engine, usage=usage, model=cfg.get("model"),
                     masking_mode=mask_mode, sourcetype=st, format=spec["format"],
                     extractions=len(spec["extractions"]), cim_model=spec["cim"]["model"],
                     confidence=spec["confidence"], latency_ms=int((time.time() - t0) * 1000),
                     tools=(engine == "agentic" and tools_on))

    # ------------------------------------------------------------------
    def _cim_required(self, sk, model):
        """装了 CIM 就用真清单（datamodel REST），否则内置最小表。"""
        if not model:
            return []
        try:
            _r, content = rest.simpleRequest(f"/servicesNS/nobody/{APP_NAME}/datamodel/model/{model}?output_mode=json",
                                             sessionKey=sk, method="GET", raiseAllErrors=True)
            desc = json.loads(json.loads(content)["entry"][0]["content"]["description"])
            fields = []
            for obj in desc.get("objects") or []:
                for f in obj.get("fields") or []:
                    if f.get("required") and f.get("fieldName") not in fields:
                        fields.append(f["fieldName"])
            if fields:
                return [f for f in fields if f not in ("_time", "tag", "host", "source", "sourcetype")][:20]
        except Exception as e:  # noqa: BLE001 — CIM app 不在 / Free 许可
            logger.info("datamodel %s unavailable, using built-in CIM table: %s", model, e)
        return ob.CIM_MIN_FIELDS.get(model, [])

    def _dryrun(self, confInfo, sk, user):
        index, st = self._index_st()
        spec = ob.normalize_spec(self._json_arg("spec"), st)
        if self._arg("props"):
            # Test what Apply will write (the edited props), not the generated spec.
            spec = ob.spec_from_props(self._arg("props"), spec)
        size = max(10, min(int(self._arg("sample_size") or self._conf_int(sk, "dryrun_rows", 1000, 10, 5000)), 5000))
        spl, fields = ob.dryrun_spl(index, st, spec, size)
        ok, reason = is_read_only(spl)  # the EVAL expressions are the model's or the user's text
        if not ok:
            raise ApiError("search_failed", reason=reason)
        t0 = time.time()
        try:
            rows = oneshot(sk, spl, count=1)
        except Exception as e:  # noqa: BLE001
            raise ApiError("search_failed", reason=str(e)[:300])
        cov = ob.coverage_from_rows(rows, fields)
        cim = ob.cim_check(spec, cov, self._cim_required(sk, spec["cim"]["model"]))
        confInfo["result"].append("coverage", json.dumps(cov, ensure_ascii=False))
        confInfo["result"].append("cim", json.dumps(cim, ensure_ascii=False))
        confInfo["result"].append("spl", spl)
        audit_record("onboard_dryrun", user, index=index, sourcetype=st, total=cov["total"],
                     overall=cov["overall"], cim_model=cim["model"], cim_missing=len(cim["missing"]),
                     latency_ms=int((time.time() - t0) * 1000))

    # ------------------------------------------------------------------
    def _app_dir(self, sk):
        app = self._arg("app") or str(self._conf(sk).get("default_app") or "search")
        if not ob.safe_app_name(app):
            raise admin.ArgValidationException("bad app name")
        home = os.environ.get("SPLUNK_HOME") or "/opt/splunk"
        d = os.path.join(home, "etc", "apps", app)
        if not os.path.isdir(d):
            raise ApiError("onboard_app_missing", app=app)
        return app, d

    def _reload(self, sk, app, name):
        try:
            rest.simpleRequest(f"/servicesNS/nobody/{app}/configs/conf-{name}/_reload",
                               sessionKey=sk, method="POST", raiseAllErrors=True)
            return True
        except Exception as e:  # noqa: BLE001
            logger.warning("conf-%s reload failed (edits apply on next restart): %s", name, e)
            return False

    def _apply(self, confInfo, sk, user):
        app, app_dir = self._app_dir(sk)
        props, transforms = self._arg("props"), self._arg("transforms")
        if not props:
            raise admin.ArgValidationException("props is required")
        try:  # both before the first write: never half an Apply
            ob.check_conf("props", props)
            ob.check_conf("transforms", transforms)
        except CodedValueError as e:
            raise admin.ArgValidationException(str(e)) from e
        out = {"app": app, "props": ob.apply_conf(app_dir, "props", props)}
        if transforms:
            out["transforms"] = ob.apply_conf(app_dir, "transforms", transforms)
        ob.record_apply(app_dir, ["props", "transforms"] if transforms else ["props"])
        out["reloaded"] = self._reload(sk, app, "props") and (not transforms or self._reload(sk, app, "transforms"))
        confInfo["result"].append("result", json.dumps(out, ensure_ascii=False))
        audit_record("onboard_apply", user, app=app, backup=bool(out["props"]["backup"]),
                     transforms=bool(transforms), reloaded=out["reloaded"])

    def _rollback(self, confInfo, sk, user):
        app, app_dir = self._app_dir(sk)
        names = ob.pop_apply(app_dir)
        if names is None:  # no record (applied before 2.0.19): both, as before
            names = ["props", "transforms"]
        skipped = {"path": "", "restored_from": "", "removed": False}
        out = {"app": app}
        for name in ("props", "transforms"):
            out[name] = ob.rollback_conf(app_dir, name) if name in names else dict(skipped)
        out["reloaded"] = all(self._reload(sk, app, n) for n in names)
        confInfo["result"].append("result", json.dumps(out, ensure_ascii=False))
        audit_record("onboard_rollback", user, app=app, files=",".join(names),
                     restored=bool(out["props"]["restored_from"] or out["transforms"]["restored_from"]))


if __name__ == "__main__":
    admin.init(CopilotOnboardHandler, admin.CONTEXT_NONE)
