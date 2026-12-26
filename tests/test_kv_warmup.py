# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""KV store warm-up after a splunkd restart (503 / connection errors for ~30 s).

KVStore.get used to map every REST error to "absent", and a notify
save_* during the window wrote the default config over the saved targets / SMTP / schedule.
Only a 404 means absent; anything else raises KVUnavailable (kv_unavailable).
"""
from __future__ import annotations

import json

import pytest
import splunk.rest as rest

import copilot_analysis
import copilot_kvstore
import copilot_notify
from copilot_api_errors import ApiError, recode
from copilot_kvstore import KVStore, KVUnavailable


class _RESTError(Exception):
    def __init__(self, status):
        super().__init__(f"HTTP {status}")
        self.statusCode = status


def _rest(monkeypatch, outcome):
    def req(url, **_k):
        if isinstance(outcome, Exception):
            raise outcome
        return None, outcome
    monkeypatch.setattr(rest, "simpleRequest", req)
    monkeypatch.setattr(copilot_kvstore, "system_key", lambda sk: sk)


def test_get_404_is_absent(monkeypatch):
    _rest(monkeypatch, _RESTError(404))
    assert KVStore("sk").get("c", "k") is None


@pytest.mark.parametrize("err", [_RESTError(503), ConnectionRefusedError("refused")])
def test_get_other_errors_raise_kv_unavailable(monkeypatch, err):
    _rest(monkeypatch, err)
    with pytest.raises(KVUnavailable) as ei:
        KVStore("sk").get("c", "k")
    assert ei.value.code == "kv_unavailable"


def test_get_returns_doc(monkeypatch):
    _rest(monkeypatch, json.dumps({"_key": "k", "v": 1}))
    assert KVStore("sk").get("c", "k") == {"_key": "k", "v": 1}


class _DownConfigKV:
    """Leases work, the config doc read fails like a warming-up KV store."""

    def __init__(self):
        self.writes = []

    def get(self, coll, key):
        if coll == copilot_notify.CONFIG_COLL:
            raise KVUnavailable()
        return None

    def insert_if_absent(self, coll, key, doc):
        return True

    def delete(self, coll, key):
        pass

    def upsert(self, coll, key, doc):
        self.writes.append((coll, key, doc))

    def batch_save(self, coll, docs):
        self.writes.extend((coll, d.get("_key"), d) for d in docs)


def test_notify_save_during_kv_warmup_writes_nothing():
    kv = _DownConfigKV()
    with pytest.raises(KVUnavailable):
        copilot_notify.save_schedule(kv, {"periods": ["daily"], "hour": 9, "tz": "UTC"})
    assert not [w for w in kv.writes if w[0] == copilot_notify.CONFIG_COLL]


def test_handler_catch_all_recodes_to_kv_unavailable():
    try:
        try:
            raise KVUnavailable()
        except Exception:
            raise ApiError("internal_error_logged")
    except ApiError as e:
        assert recode(e).code == "kv_unavailable"


class _HeldLockDownKV(_DownConfigKV):
    """Someone holds the config lock; reading it fails like a warming-up KV."""

    def __init__(self):
        super().__init__()
        self.deletes = []

    def insert_if_absent(self, coll, key, doc):
        return False

    def get(self, coll, key):
        raise KVUnavailable()

    def delete(self, coll, key):
        self.deletes.append((coll, key))


def test_config_lock_unreadable_does_not_free_the_holders_lock():
    kv = _HeldLockDownKV()
    with pytest.raises(KVUnavailable):
        copilot_notify.save_schedule(kv, {"periods": ["daily"], "hour": 9, "tz": "UTC"})
    assert kv.deletes == [] and kv.writes == []


class _LockInsertDownKV(_HeldLockDownKV):
    """The lock claim itself fails (503 on insert), the config doc reads fine."""

    def insert_if_absent(self, coll, key, doc):
        raise _RESTError(503)

    def get(self, coll, key):
        return None


def test_config_lock_claim_error_writes_nothing_and_frees_nothing():
    kv = _LockInsertDownKV()
    with pytest.raises(copilot_notify.CodedError) as ei:
        copilot_notify.save_schedule(kv, {"periods": ["daily"], "hour": 9, "tz": "UTC"})
    assert ei.value.code == "kv_unavailable"
    assert kv.deletes == [] and kv.writes == []


def test_upsert_target_claim_error_frees_nothing():
    kv = _LockInsertDownKV()
    with pytest.raises(copilot_notify.CodedError):
        copilot_notify.upsert_target(kv, "sk", {"name": "t", "channel": "feishu",
                                                "webhook_url": "https://open.feishu.cn/x"})
    assert kv.deletes == [] and kv.writes == []


def test_analysis_record_kv_warmup_is_not_an_empty_record():
    with pytest.raises(KVUnavailable):
        copilot_analysis.get_record(_HeldLockDownKV(), "rid")
