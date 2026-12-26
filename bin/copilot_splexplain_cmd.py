#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""`| splexplain [spl="<query>"]` — explain a SPL and propose a faster equivalent.

Streaming search command (commands.conf [splexplain]). Either explains the
`spl=` argument (emits one row) or, without it, each incoming event's `search`
field (e.g. `| rest /services/saved/searches | splexplain`) — the explanation
columns are added to the event. Core lives in copilot_splexplain so
copilot_explain op=explain_spl gives the identical answer.
"""
from __future__ import annotations

import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from splunklib.searchcommands import (  # noqa: E402
    Configuration, Option, StreamingCommand, dispatch,
)

from copilot_cmd_lang import ErrLangMixin  # noqa: E402

_COLS = ("summary", "risks", "optimized_spl", "why", "equivalent", "estimated_gain", "steps")


@Configuration(local=True)
class SplExplainCommand(ErrLangMixin, StreamingCommand):
    spl = Option(require=False)
    lang = Option(require=False)
    field = Option(require=False, default="search")

    def _err(self, msg: str, *args) -> None:
        # splunklib formats messages with str.format(); pre-format + escape braces.
        self.write_error((msg % args if args else msg).replace("{", "{{").replace("}", "}}"))

    def _explain(self, spl: str, user: str, session_key: str) -> dict:
        from copilot_audit import record as audit_record
        from copilot_splexplain import explain_spl

        t0 = time.time()
        result, engine, usage = explain_spl(session_key, spl, user, self.lang)
        audit_record("explain_spl", user, via="search_command", engine=engine, usage=usage,
                     input_chars=len(spl), latency_ms=int((time.time() - t0) * 1000),
                     estimated_gain=result.get("estimated_gain"))
        out = {}
        for c in _COLS:
            v = result.get(c)
            out[c] = json.dumps(v, ensure_ascii=False) if isinstance(v, (list, dict)) else v
        return out

    def stream(self, records):
        info = self._metadata.searchinfo
        session_key, user = info.session_key, getattr(info, "username", "") or "unknown"

        from copilot_gate import CAP_USE, GateContext
        from copilot_llm import LLMError

        try:
            ctx = GateContext(session_key, user)
            ctx._require_capability(CAP_USE)  # no rst_copilot_* role -> no seat, no LLM
            ctx._enforce_rate_limit()
        except Exception as e:  # noqa: BLE001 — ApiError carries code + params
            self._exc("splexplain", e)
            return

        if self.spl:
            # Argument mode: one synthetic row; drain (ignore) any upstream events.
            for _ in records:
                pass
            try:
                row = self._explain(self.spl, user, session_key)
            except LLMError as e:
                self._err("splexplain: LLM error — %s", str(e)[:300])
                return
            except Exception as e:  # noqa: BLE001 — ApiError (e.g. llm_not_configured) carries .detail
                # Uncaught, splunklib str.format()s the JSON text itself and dies
                # with KeyError, hiding the real message.
                self._exc("splexplain", e)
                return
            yield {"_time": time.time(), "spl": self.spl, **row}
            return

        n = 0
        for rec in records:
            spl = (rec.get(self.field) or "").strip()
            if not spl:
                yield rec
                continue
            n += 1
            if n > 20:  # ponytail: hard cap — one LLM call per event; raise when a customer asks
                self.write_warning("splexplain: only the first 20 events were explained")
                yield rec
                continue
            try:
                rec.update(self._explain(spl, user, session_key))
            except LLMError as e:
                rec["splexplain_error"] = str(e)[:300]
            except Exception as e:  # noqa: BLE001
                from copilot_coded import exc_message
                rec["splexplain_error"] = exc_message(e, self._error_lang())
            yield rec


if __name__ == "__main__":
    dispatch(SplExplainCommand, sys.argv, sys.stdin, sys.stdout, __name__)
