# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Optional embedding support for semantic KB retrieval.

Provider-agnostic and OFF by default — set copilot.conf [embeddings] enabled=1
+ base_url + model to turn it on. When enabled, KB chunks get a vector at
upload time and retrieval ranks by cosine similarity (paraphrase-tolerant),
falling back to keyword scoring for un-vectorized chunks or any failure. With
embeddings disabled the KB behaves exactly as before (keyword only)."""

import json
import logging
import math
from urllib.parse import urlsplit

import requests
import splunk.entity as entity

from copilot_coded import MESSAGES, CodedValueError
from copilot_secrets import get_secret, store_secret
from copilot_syskey import system_key

logger = logging.getLogger(__name__)

APP_NAME = "rst_splunk_ai_copilot"
_TIMEOUT = 20

# Dedicated embeddings api_key in storage/passwords (encrypted). Precedence in
# _resolve_api_key: conf api_key > this stored key > the LLM key (fallback).
EMB_KEY_CRED = "copilot_embeddings_api_key"

# UI sentinel: "keep the stored key" — same as the LLM settings handler.
KEEP_SENTINEL = "__keep__"


def _truthy(v) -> bool:
    return str(v or "").strip().lower() in ("1", "true", "yes", "on")


def _resolve_api_key(session_key, conf_key: str) -> str:
    if conf_key:
        return conf_key
    stored = get_secret(session_key, EMB_KEY_CRED)
    if stored:
        return stored
    # Reuse the LLM key when a separate embeddings key isn't set.
    try:
        from copilot_config import get_stored_api_key
        return get_stored_api_key(session_key) or ""
    except Exception:
        return ""


def config(session_key) -> dict | None:
    """Return {base_url, model, api_key} when embeddings are enabled+configured,
    else None."""
    try:
        ent = entity.getEntity("configs/conf-copilot", "embeddings", namespace=APP_NAME,
                               owner="nobody", sessionKey=session_key)
    except Exception:
        return None
    enabled = str(ent.get("enabled", "")).strip().lower() in ("1", "true", "yes", "on")
    base_url = (ent.get("base_url") or "").strip().rstrip("/")
    model = (ent.get("model") or "").strip()
    if not (enabled and base_url and model):
        return None
    api_key = _resolve_api_key(session_key, (ent.get("api_key") or "").strip())
    if not api_key:
        return None
    from copilot_config import get_masking_mode
    try:
        reindex_batch = int(ent.get("reindex_batch") or 64)
    except ValueError:
        reindex_batch = 64
    return {"base_url": base_url, "model": model, "api_key": api_key,
            "mask_mode": get_masking_mode(session_key), "reindex_batch": reindex_batch,
            "max_input_chars": _input_cap(ent.get("max_input_chars"))}


# Per-input clip. One text over the provider's input limit fails the WHOLE batch
# request, every time it is retried. ponytail: chars, not tokens — 8000 CJK chars
# is ~8000 tokens, under OpenAI's 8191; 512-token local models (bge etc.) need
# [embeddings] max_input_chars lowered (~500).
MAX_INPUT_CHARS = 8000
MAX_INPUT_CHARS_CEIL = 100000   # settings-page bound; no provider takes more per input


def _input_cap(v) -> int:
    """[embeddings] max_input_chars; blank / garbage / non-positive -> default."""
    try:
        n = int(v)
    except (TypeError, ValueError):
        return MAX_INPUT_CHARS
    return n if n > 0 else MAX_INPUT_CHARS


def signature(cfg) -> str:
    """Which vector space a vector lives in: model + endpoint (host[:port]/path,
    no userinfo / query, so never a secret). Stored per row as vec_sig: a model
    or base_url change makes old vectors incomparable, not just drifted."""
    u = urlsplit(cfg.get("base_url") or "")
    host = (u.hostname or "") + (f":{u.port}" if u.port else "")
    return f"{cfg.get('model') or ''}@{host}{u.path.rstrip('/')}"


def _record_usage(cfg, texts, body, user=None) -> None:
    """Embeddings are a paid call like the LLM: write the same audit event
    (sourcetype=copilot:audit total_tokens) so copilot_usage's monthly token
    budget counts them. Provider-reported usage when present, else the
    tokenizer-free estimate conversation history uses. Never raises."""
    try:
        usage = body.get("usage") if isinstance(body.get("usage"), dict) else {}
        total = usage.get("total_tokens") or usage.get("prompt_tokens")
        if not isinstance(total, int) or total <= 0:
            from copilot_conversations import estimate_tokens
            total = sum(estimate_tokens(t) for t in texts)
        from copilot_audit import record
        record("embeddings", user, model=cfg.get("model"), texts=len(texts),
               usage={"prompt_tokens": total, "total_tokens": total})
    except Exception:
        pass


def embed(session_key, texts: list, cfg: dict | None = None, user=None) -> list | None:
    """Return one vector per input text, or None if embeddings are disabled /
    unconfigured / the call fails (caller then uses keyword scoring).

    Every None-because-of-a-FAILURE path logs. A silent None is indistinguishable
    from "embeddings are off", and at upload time it means the doc is stored
    permanently un-vectorized with no backfill — an operator has to be able to
    see that in splunkd.log. "Disabled" stays quiet: that's not a fault."""
    return embed_checked(session_key, texts, cfg, user=user)[0]


def embed_checked(session_key, texts: list, cfg: dict | None = None, user=None) -> tuple:
    """embed() plus why it failed: (vectors | None, reason). reason is None on
    success / disabled, else:
      "rejected"  — HTTP 4xx other than 408/429: the provider refused THESE texts;
      "throttled" — 408 / 429 / network error / timeout: rate limit or capacity,
                    may hit a big request while a tiny one still fits — says
                    nothing about the texts;
      "transient" — 5xx / malformed body: the provider, or (some providers) a
                    bad text answered with 5xx.
    `user` is who the paid call is attributed to in the audit (None -> "unknown")."""
    if not texts:
        return [], None
    cfg = cfg or config(session_key)
    if not cfg:
        return None, None  # disabled / unconfigured — expected, not a failure
    # The embeddings endpoint is an outbound provider like the LLM: texts leave
    # masked per [masking] mode. This is the ONE place KB chunks and queries are
    # masked for embedding, so stored vectors and query vectors always agree
    # (same mode) and nothing is masked twice. Stored KB text stays raw.
    mode = cfg.get("mask_mode")
    if not mode:
        from copilot_config import get_masking_mode
        mode = get_masking_mode(session_key)
    from copilot_masking import mask_text
    cap = _input_cap(cfg.get("max_input_chars"))
    texts = [mask_text(t, mode)[:cap] for t in texts]
    try:
        r = requests.post(
            f"{cfg['base_url']}/embeddings",
            headers={"Authorization": f"Bearer {cfg['api_key']}", "Content-Type": "application/json"},
            json={"model": cfg["model"], "input": texts},
            timeout=_TIMEOUT,
        )
        if r.status_code != 200:
            logger.warning("embeddings HTTP %s from %s (%d texts) — falling back to keyword "
                           "scoring; chunks embedded in this call get no vector",
                           r.status_code, cfg["base_url"], len(texts))
            if r.status_code in (408, 429):
                return None, "throttled"
            return None, "rejected" if 400 <= r.status_code < 500 else "transient"
        body = r.json()
        data = body.get("data") or []
        vecs = [d.get("embedding") for d in data if isinstance(d, dict)]
        if len(vecs) != len(texts) or any(not isinstance(v, list) for v in vecs):
            logger.warning("embeddings returned %d usable vectors for %d texts (model=%s) — "
                           "unusable response, falling back to keyword scoring",
                           len(vecs), len(texts), cfg["model"])
            return None, "transient"
        _record_usage(cfg, texts, body, user)
        return vecs, None
    except Exception as e:
        logger.warning("embeddings call failed (%s: %s) — falling back to keyword scoring",
                       type(e).__name__, str(e)[:200])
        # ValueError: body is not JSON (malformed); anything else is the network.
        return None, "transient" if isinstance(e, ValueError) else "throttled"


def cosine(a: list, b: list) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0 or nb == 0:
        return 0.0
    return dot / (na * nb)


def encode_vec(vec) -> str:
    try:
        return json.dumps([round(float(x), 6) for x in vec])
    except Exception:
        return ""


def decode_vec(s: str):
    if not s:
        return None
    try:
        v = json.loads(s)
        return v if isinstance(v, list) else None
    except Exception:
        return None


# --- Settings-page support (was conf-only edit before M5) -------------------

def read_settings(session_key) -> dict:
    """Non-secret embeddings config + whether a DEDICATED key is set. Never
    returns the key. Blank key means retrieval reuses the LLM key."""
    try:
        ent = entity.getEntity("configs/conf-copilot", "embeddings", namespace=APP_NAME,
                               owner="nobody", sessionKey=session_key)
    except Exception:
        ent = {}
    has_conf = bool((ent.get("api_key") or "").strip())
    has_stored = bool(get_secret(session_key, EMB_KEY_CRED))
    return {
        "enabled": "true" if _truthy(ent.get("enabled")) else "false",
        "base_url": (ent.get("base_url") or "").strip(),
        "model": (ent.get("model") or "").strip(),
        "dims": (ent.get("dims") or "").strip(),
        "max_input_chars": str(_input_cap(ent.get("max_input_chars"))),
        "api_key_configured": "true" if (has_conf or has_stored) else "false",
        "api_key_source": "conf" if has_conf else "storage" if has_stored else "llm_fallback",
    }


def save_config(session_key, fields: dict) -> None:
    """Persist [embeddings] enabled/base_url/model/dims/max_input_chars to local/copilot.conf and the
    dedicated api_key to storage/passwords."""
    cap = fields.get("max_input_chars")
    if cap is not None:
        cap = str(cap).strip()   # blank = back to the default
        if cap and not (cap.isdecimal() and 0 < int(cap) <= MAX_INPUT_CHARS_CEIL):
            raise CodedValueError("embeddings_max_chars_invalid", max=MAX_INPUT_CHARS_CEIL)
    ent = entity.getEntity("configs/conf-copilot", "embeddings", namespace=APP_NAME,
                           owner="nobody", sessionKey=session_key)
    api_key = fields.get("api_key")
    fresh_key = api_key and api_key != KEEP_SENTINEL
    if fields.get("base_url") is not None and not fresh_key and _resolve_api_key(session_key, ""):
        _require_saved_url(session_key, fields.get("base_url"), ent.get("base_url"))
    if (ent.get("base_url") or "").strip() and (ent.get("model") or "").strip():
        # Before the config changes: pin which space 2.0.7's untagged vectors are in.
        import copilot_kb
        copilot_kb.remember_legacy_sig(session_key, signature(
            {"base_url": ent["base_url"].strip().rstrip("/"), "model": ent["model"].strip()}))
    if fields.get("enabled") is not None:
        ent["enabled"] = "1" if _truthy(fields.get("enabled")) else "0"
    for k in ("base_url", "model", "dims", "max_input_chars"):
        if fields.get(k) is not None:
            ent[k] = str(fields[k]).strip()
    entity.setEntity(ent, sessionKey=system_key(session_key))
    if api_key and api_key != KEEP_SENTINEL:
        store_secret(session_key, EMB_KEY_CRED, api_key)


def _require_saved_url(session_key, url, emb_url) -> None:
    """Stored key (dedicated, or the LLM key it falls back to) may only go to the
    saved embeddings URL or the saved LLM URL."""
    from copilot_config import load_llm_config, require_saved_base_url
    try:
        llm_url = load_llm_config(session_key, validate=False).get("base_url")
    except Exception:
        llm_url = ""
    require_saved_base_url(url, emb_url, llm_url)


def test(session_key, fields: dict, user=None) -> dict:
    """Probe the embeddings endpoint (submitted fields, or stored/LLM key when
    api_key blank). Returns {ok, dim} or {ok: False, error}."""
    base_url = (fields.get("base_url") or "").strip().rstrip("/")
    model = (fields.get("model") or "").strip()
    api_key = fields.get("api_key")
    if not api_key or api_key == KEEP_SENTINEL:
        _require_saved_url(session_key, base_url, read_settings(session_key).get("base_url"))
        api_key = _resolve_api_key(session_key, "")
    if not (base_url and model and api_key):
        return {"ok": False, "error": MESSAGES["embeddings_test_incomplete"], "error_code": "embeddings_test_incomplete"}
    vecs = embed(session_key, ["ping"], cfg={"base_url": base_url, "model": model, "api_key": api_key}, user=user)
    if not vecs or not vecs[0]:
        return {"ok": False, "error": MESSAGES["embeddings_test_failed"], "error_code": "embeddings_test_failed"}
    return {"ok": True, "dim": len(vecs[0])}
