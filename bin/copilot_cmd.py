#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""`| copilot "<question>" [index=<idx>] [run=t|f]` — NL→SPL from the search bar.

Generating search command (commands.conf [copilot]). Same pipeline as the
copilot_nl2spl REST handler: license + rate-limit gate (copilot_gate), live
schema context, router (agentic or requests), read-only guard, audit. With
run=t (default) the generated SPL runs as a oneshot and its rows ARE the
command's output, so `| copilot "..." | stats ...` composes like any search.
run=f emits one row {spl, confidence, explanation} for review.

ponytail: the handler keeps cache / threads / KB / progress; the search bar
needs none of those, so the 5-call core is repeated here rather than
threading a "no-frills" flag through the handler.
"""
from __future__ import annotations

import logging
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from splunklib.searchcommands import (  # noqa: E402
    Configuration, GeneratingCommand, Option, dispatch, validators,
)

from copilot_cmd_lang import ErrLangMixin  # noqa: E402

logger = logging.getLogger("copilot_cmd")


def generate_spl(session_key: str, question: str, user: str, index: str | None = None,
                 sourcetype: str | None = None, lang: str | None = None,
                 use_splunk: bool = True) -> tuple[dict, str, dict | None]:
    """Core NL→SPL: (result, engine, usage). Raises LLMError / ApiError.
    ``use_splunk=False`` (MCP) keeps ``session_key`` out of every search: no live
    schema context and no agent tools."""
    import copilot_bootstrap
    import copilot_router
    from copilot_config import agentic_tools_enabled, get_masking_mode, load_llm_config
    from copilot_nl2spl_handler import TOOL_ADDENDUM
    from copilot_prompts import SYSTEM_PROMPT, build_user_prompt, resolve_language, with_language
    from copilot_schema import build_schema_context

    mask_mode = get_masking_mode(session_key)
    try:
        schema = build_schema_context(session_key, index=index, sourcetype=sourcetype,
                                      mask_mode=mask_mode, user=user) if use_splunk else ""
    except Exception as e:  # noqa: BLE001 — schema is a hint, never blocks
        logger.warning("schema fetch failed (non-fatal): %s", e)
        schema = ""
    hints = {k: v for k, v in (("index", index), ("sourcetype", sourcetype)) if v}
    cfg = load_llm_config(session_key)
    tools_on = use_splunk and copilot_bootstrap.agentic_available() and agentic_tools_enabled("nl2spl")
    system = SYSTEM_PROMPT + TOOL_ADDENDUM if tools_on else SYSTEM_PROMPT
    from copilot_toolguard import ANALYST_SPL_NOTE
    system = with_language(system + ANALYST_SPL_NOTE, resolve_language(cfg.get("response_language"), lang))
    user_prompt = build_user_prompt(question, hints or None, schema or None, None, None)
    return copilot_router.chat_json(session_key, system, user_prompt, cfg, tools=tools_on,
                                    mask_mode=mask_mode, user_name=user)


_BARE_OPTION = re.compile(r"[A-Za-z_]\w*=\S*")


def _is_option(cls, name):
    return isinstance(getattr(cls, name, None), Option)


def _osa(a, b):
    """Edit distance with adjacent transpositions (rnu -> run is one edit)."""
    d = [[i + j if i * j == 0 else 0 for j in range(len(b) + 1)] for i in range(len(a) + 1)]
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def _near_option(cls, name):
    """The option `name` is one edit away from (case-insensitive), or None.
    Only names no longer than the option: a dropped / swapped / wrong letter
    is a typo (rn, rnu, cout, RUn), an extra one is usually a word (runs=5,
    counts=3)."""
    low = name.lower()
    for opt in sorted(n for n in dir(cls) if not n.startswith("_") and _is_option(cls, n)):
        if name != opt and len(name) <= len(opt) and _osa(low, opt) <= 1:  # RUn=f: case only, still a typo
            return opt
    return None


# reporting: results (usually `stats … by`, no _raw) belong in the Statistics
# table. As the default streaming type they landed on the Events tab as blank rows.
@Configuration(type="reporting")
class CopilotCommand(ErrLangMixin, GeneratingCommand):
    index = Option(require=False)
    sourcetype = Option(require=False)
    # `run`, not `execute`: SearchCommand already owns an `execute` attribute.
    run = Option(require=False, default=True, validate=validators.Boolean())
    count = Option(require=False, default=1000, validate=validators.Integer(1, 50000))
    lang = Option(require=False)

    def _protocol_v2_option_parser(self, arg):
        """splunklib splits every argument at its first "=". Splunk hands the
        quoted question over as ONE argument without its quotes, so
        `| copilot "show events where user=admin"` died with "Unrecognized
        option: show events where user=admin" (rc8). Only `<one of this
        command's options>=value` is an option; anything else is question text,
        except a bare `name=value` whose name is one edit away from an option
        (rn=f, cout=5): that is a typo, reported by generate() instead of
        silently becoming part of the question. An option value never holds
        whitespace (index / sourcetype names, t|f, a number, a language), so a
        quoted question that merely starts like one ("index=wineventlog failed
        logons by user") stays a question.
        Overrides a PRIVATE splunklib hook, verified against splunk-sdk 3.0.1
        (scripts/requirements-agentic-lock.txt); test_splunklib_option_hook
        fails if a bump renames it."""
        name, sep, value = arg.partition("=")
        if sep and _is_option(type(self), name) and not any(c.isspace() for c in value):
            return [name, value]
        if sep and _BARE_OPTION.fullmatch(arg):
            near = _near_option(type(self), name)
            if near:
                self._option_typo = (name, near)
        return [arg]

    def _err(self, msg: str, *args) -> None:
        # splunklib formats messages with str.format(); pre-format here and
        # escape braces so JSON / SPL in the text cannot break it.
        self.write_error((msg % args if args else msg).replace("{", "{{").replace("}", "}}"))

    def generate(self):
        typo = getattr(self, "_option_typo", None)
        if typo:
            self._coded("copilot", "cmd_option_typo", name=typo[0], option=typo[1])
            return
        question = " ".join(self.fieldnames).strip()
        if not question:
            self._err('usage: | copilot "<question>" [index=<idx>] [run=t|f]')
            return
        info = self._metadata.searchinfo
        session_key, user = info.session_key, getattr(info, "username", "") or "unknown"

        from copilot_audit import record as audit_record
        from copilot_gate import CAP_USE, GateContext
        from copilot_llm import LLMError
        from copilot_preview import is_read_only
        from copilot_schema import oneshot

        ctx = GateContext(session_key, user)
        t0 = time.time()
        try:
            ctx._require_capability(CAP_USE)  # no rst_copilot_* role -> no seat, no LLM
            ctx._enforce_rate_limit()
            result, engine, usage = generate_spl(session_key, question, user, self.index,
                                                 self.sourcetype, self.lang)
        except LLMError as e:
            self._err("copilot: LLM error — %s", str(e)[:300])
            audit_record("nl2spl", user, via="search_command", input_chars=len(question),
                         latency_ms=int((time.time() - t0) * 1000), refused=True, error=str(e)[:200])
            return
        except Exception as e:  # noqa: BLE001 — ApiError (license / rate / forbidden) or anything else
            self._exc("copilot", e)
            return

        spl = result.get("spl")
        audit_record("nl2spl", user, via="search_command", engine=engine, usage=usage,
                     input_chars=len(question), latency_ms=int((time.time() - t0) * 1000),
                     refused=(spl is None), confidence=result.get("confidence"),
                     scoped=bool(self.index))
        if not spl:
            self._coded("copilot", "cmd_unexpressible",
                        reason=result.get("explanation") or result.get("confidence_reason") or "")
            return
        ok, reason = is_read_only(spl)
        if not ok:
            self._coded("copilot", "cmd_spl_rejected", reason=reason, spl=spl)
            return

        if not self.run:
            yield {"_time": time.time(), "spl": spl, "confidence": result.get("confidence") or "",
                   "explanation": result.get("explanation") or "", "engine": engine}
            return

        self.write_info(("copilot SPL: " + spl).replace("{", "{{").replace("}", "}}"))
        query = spl if spl.lstrip().startswith(("|", "search ")) else "search " + spl
        try:
            rows = oneshot(session_key, query, count=self.count)
        except Exception as e:  # noqa: BLE001
            self._coded("copilot", "cmd_spl_failed", reason=str(e)[:300], spl=spl)
            return
        for row in rows:
            yield row


if __name__ == "__main__":
    dispatch(CopilotCommand, sys.argv, sys.stdin, sys.stdout, __name__)
