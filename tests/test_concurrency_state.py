# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Concurrency + state-machine integrity tests for the KV-backed subsystems.

Splunk's KV store gives us exactly ONE atomic primitive: a unique-`_key` insert
that returns 409 if the key exists. No transactions, no CAS, no per-field update,
no unique constraint on anything else. Every correctness property below therefore
has to be built out of that one primitive — so these tests model it exactly:
`_FakeKV.insert` raises a 409 RESTException under a real lock, and everything
else (get / upsert / delete / query) is deliberately NON-atomic, the way the real
store behaves. A fake that serialized upserts too would make lost-update bugs
untestable.

Scenario coverage (the seven the audit asked for):
  1. same operation concurrently ......... lease / enqueue / boundary claim
  2. failure halfway through ............. crashed report generation, dead sender
  3. client retry after timeout .......... enqueue idempotency, double settle
  4. old client vs new server ............ delivery doc predating `endpoint`
  5. multiple instances, same task ....... two tick_outbox / tick_reports racing
  6. stale client data ................... concurrent notify-config writes
  7. duplicate / late / out-of-order ..... late failure after success
"""
from __future__ import annotations

import sys
import threading
import time
import types

import pytest


# --------------------------------------------------------------------------- #
# A KV store fake with the real store's atomicity guarantees — no more, no less.
# --------------------------------------------------------------------------- #

class _RESTException(Exception):
    def __init__(self, status):
        super().__init__(f"HTTP {status}")
        self.statusCode = status


class _FakeKV:
    """Models Splunk KV: `insert` is atomic on _key, everything else is not."""

    def __init__(self):
        self.docs: dict[str, dict] = {}      # "coll/key" -> doc
        self._insert_lock = threading.Lock()  # the SERVER-side uniqueness check
        self._rv_key = None
        self._rv_barrier = None
        self._rv_timeout = 0.5

    def rendezvous_on(self, coll, key, parties, timeout=0.5):
        """Hold every reader of this doc until `parties` of them have read it (or
        `timeout` elapses).

        Read-modify-write bugs live in the gap between the read and the write.
        Threads released from a single start barrier rarely land in that gap —
        under the GIL each one usually runs read..write without yielding, so the
        race simply doesn't reproduce and the test passes with OR without the
        fix. (Both the lease-reclaim and lost-update tests silently did exactly
        that: mutation testing caught them surviving.) Parking readers here makes
        the interleaving deterministic. The timeout keeps the FIXED code — where
        serialization means fewer readers ever arrive — from deadlocking."""
        self._rv_key = self._k(coll, key)
        self._rv_barrier = threading.Barrier(parties)
        self._rv_timeout = timeout

    def _k(self, coll, key):
        return f"{coll}/{key}"

    def get(self, coll, key):
        d = self.docs.get(self._k(coll, key))
        out = dict(d) if d else None
        if self._rv_barrier is not None and self._k(coll, key) == self._rv_key:
            try:
                self._rv_barrier.wait(timeout=self._rv_timeout)
            except threading.BrokenBarrierError:
                pass
        return out

    def insert(self, coll, doc):
        key = doc["_key"]
        with self._insert_lock:
            if self._k(coll, key) in self.docs:
                raise _RESTException(409)
            self.docs[self._k(coll, key)] = dict(doc)
        return doc

    def insert_if_absent(self, coll, key, doc):
        body = dict(doc)
        body["_key"] = key
        try:
            self.insert(coll, body)
            return True
        except _RESTException as e:
            if e.statusCode == 409:
                return False
            raise

    def upsert(self, coll, key, doc):
        # Intentionally unsynchronized: last writer wins, exactly like batch_save.
        body = dict(doc)
        body["_key"] = key
        self.docs[self._k(coll, key)] = body
        return [body]

    def delete(self, coll, key):
        self.docs.pop(self._k(coll, key), None)

    def query(self, coll, query=None, sort=None, limit=200, skip=0, fields=None):
        rows = [dict(v) for k, v in self.docs.items() if k.startswith(coll + "/")]
        if query:
            rows = [r for r in rows if _matches(r, query)]
        return rows[:limit]

    def query_all(self, coll, query=None, **kw):
        return self.query(coll, query=query, limit=10 ** 6)


def _matches(row, query):
    for field, cond in query.items():
        val = row.get(field)
        if isinstance(cond, dict):
            if "$in" in cond and val not in cond["$in"]:
                return False
            if "$lte" in cond and not (val is not None and val <= cond["$lte"]):
                return False
        elif val != cond:
            return False
    return True


def _scheduler():
    """Scheduled report generation is Enterprise (ee/report_scheduler.py):
    skipped in the open-source tree."""
    return pytest.importorskip("ee.report_scheduler")


def _run_concurrently(fn, n):
    """Start n threads on a barrier so they collide as tightly as possible."""
    barrier = threading.Barrier(n)
    results: list = [None] * n
    errors: list = [None] * n

    def worker(i):
        try:
            barrier.wait(timeout=10)
            results[i] = fn(i)
        except Exception as e:  # noqa: BLE001 — recorded, asserted on by callers
            errors[i] = e

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    return results, errors


@pytest.fixture
def kv():
    return _FakeKV()


@pytest.fixture
def notify(monkeypatch):
    """copilot_notify with its secret store and channel send stubbed out."""
    import copilot_notify as n

    fake_sec = types.ModuleType("copilot_secrets")
    store: dict = {}
    fake_sec.store_secret = lambda sk, k, v: store.__setitem__(k, v)
    fake_sec.get_secret = lambda sk, k: store.get(k)
    fake_sec.delete_secret = lambda sk, k: store.pop(k, None)
    monkeypatch.setitem(sys.modules, "copilot_secrets", fake_sec)
    return n


# --------------------------------------------------------------------------- #
# 1 + 5. Same operation concurrently / multiple instances on one task
# --------------------------------------------------------------------------- #

class TestDeliveryLease:
    def test_fresh_lease_has_exactly_one_winner(self, kv, notify):
        now = time.time()
        results, errors = _run_concurrently(
            lambda i: notify._acquire_lease(kv, "job1", f"tok{i}", now), 8)
        assert not any(errors), errors
        assert sum(1 for r in results if r) == 1, results

    def test_expired_lease_reclaim_has_exactly_one_winner(self, kv, notify):
        """Regression: the reclaim path was delete()+insert_if_absent(), which is
        not atomic — M2's delete removed M1's freshly-won lease and both then
        believed they held it, double-sending the alert."""
        now = time.time()
        kv.insert_if_absent(notify.LEASES_COLL, "job1",
                            {"_key": "job1", "token": "dead-holder", "exp": now - 1})
        # Force every worker to observe the SAME expired lease before any of them
        # acts on it — otherwise the loser usually reads the winner's fresh lease
        # and bails for the right reason by accident.
        kv.rendezvous_on(notify.LEASES_COLL, "job1", 8)
        results, errors = _run_concurrently(
            lambda i: notify._acquire_lease(kv, "job1", f"tok{i}", now), 8)
        assert not any(errors), errors
        assert sum(1 for r in results if r) == 1, (
            f"{sum(1 for r in results if r)} workers reclaimed the same expired lease")

    def test_live_lease_is_never_stolen(self, kv, notify):
        now = time.time()
        kv.insert_if_absent(notify.LEASES_COLL, "job1",
                            {"_key": "job1", "token": "alive", "exp": now + 120})
        results, _ = _run_concurrently(
            lambda i: notify._acquire_lease(kv, "job1", f"tok{i}", now), 5)
        assert not any(results)

    def test_reclaim_markers_are_swept_when_stale(self, kv, notify):
        now = time.time()
        rk = notify._reclaim_key("job1", now - 10_000)
        kv.insert_if_absent(notify.LEASES_COLL, rk, {"_key": rk, "ts": now - 10_000})
        assert notify._sweep_reclaim_markers(kv, now) == 1
        assert kv.get(notify.LEASES_COLL, rk) is None

    def test_reclaim_markers_survive_while_still_guarding(self, kv, notify):
        now = time.time()
        rk = notify._reclaim_key("job1", now)
        kv.insert_if_absent(notify.LEASES_COLL, rk, {"_key": rk, "ts": now})
        assert notify._sweep_reclaim_markers(kv, now) == 0
        assert kv.get(notify.LEASES_COLL, rk) is not None


# --------------------------------------------------------------------------- #
# 3. Client retries after a timeout — enqueue must be idempotent
# --------------------------------------------------------------------------- #

class TestEnqueueIdempotency:
    def _target(self):
        return {"id": "t1", "name": "SOC", "channel": "webhook",
                "webhook_url": "https://hooks.example.com/x"}

    def test_concurrent_enqueue_of_same_ref_creates_one_doc(self, kv, notify):
        results, errors = _run_concurrently(
            lambda i: notify.enqueue(kv, "alert", "ref-1", self._target(), {"b": i}), 10)
        assert not any(errors), errors
        assert sum(1 for r in results if r) == 1, results
        docs = kv.query(notify.DELIVERIES_COLL)
        assert len(docs) == 1

    def test_sequential_retry_of_same_ref_creates_one_doc(self, kv, notify):
        assert notify.enqueue(kv, "alert", "ref-1", self._target(), {"b": 1}) is True
        assert notify.enqueue(kv, "alert", "ref-1", self._target(), {"b": 2}) is False
        assert len(kv.query(notify.DELIVERIES_COLL)) == 1


# --------------------------------------------------------------------------- #
# 7. Duplicate / late / out-of-order settle — terminal states are absorbing
# --------------------------------------------------------------------------- #

class TestTerminalStates:
    def _job(self, **kw):
        d = {"_key": "k", "status": "queued", "attempts": 0, "max_attempts": 6}
        d.update(kw)
        return d

    def test_sent_is_absorbing_against_a_late_failure(self, notify):
        job = notify.apply_finish(self._job(), ok=True)
        assert job["status"] == "sent"
        again = notify.apply_finish(job, ok=False, error="late 500", retryable=True)
        assert again["status"] == "sent", "a late failure resurrected a delivered alert"
        assert again["attempts"] == 0
        assert again["last_error"] == ""

    def test_dead_is_absorbing(self, notify):
        job = notify.apply_finish(self._job(attempts=5), ok=False,
                                  error="boom", retryable=True)
        assert job["status"] == "dead"
        again = notify.apply_finish(job, ok=True)
        assert again["status"] == "dead", "a dead-lettered delivery was silently revived"

    def test_settled_delivery_leaves_the_due_queue(self, kv, notify):
        now = time.time()
        kv.insert_if_absent(notify.DELIVERIES_COLL, "d1", {
            "_key": "d1", "status": "sent", "next_attempt_at": now - 1})
        assert notify._due(kv, now) == []


# --------------------------------------------------------------------------- #
# 2 + 5. Two workers, one delivery — exactly one external send
# --------------------------------------------------------------------------- #

class TestOutboxWorker:
    def _seed(self, kv, notify, now, **over):
        import json
        doc = {
            "_key": "alert:r1:t1", "kind": "alert", "ref": "r1", "target_id": "t1",
            "channel": "webhook", "webhook_url": "https://hooks.example.com/x",
            "endpoint": json.dumps({"channel": "webhook",
                                    "webhook_url": "https://hooks.example.com/x"}),
            "body": json.dumps({"text": "hi"}), "secret_set": False,
            "status": "queued", "attempts": 0, "max_attempts": 6,
            "next_attempt_at": now - 1, "created_at": now, "updated_at": now,
        }
        doc.update(over)
        kv.insert_if_absent(notify.DELIVERIES_COLL, doc["_key"], doc)
        return doc

    def test_two_concurrent_ticks_send_once(self, kv, notify, monkeypatch):
        import copilot_channels as channels
        now = time.time()
        self._seed(kv, notify, now)
        sends = []
        lock = threading.Lock()

        def slow_send(fields, body, **kw):
            with lock:
                sends.append(fields)
            time.sleep(0.15)          # widen the window a real HTTP POST creates

        monkeypatch.setattr(channels, "send", slow_send)
        results, errors = _run_concurrently(lambda i: notify.tick_outbox(kv, "SK"), 6)
        assert not any(errors), errors
        assert len(sends) == 1, f"delivered {len(sends)} times"
        assert sum(results) == 1
        assert kv.get(notify.DELIVERIES_COLL, "alert:r1:t1")["status"] == "sent"

    def test_tick_counts_successes_not_attempts(self, kv, notify, monkeypatch):
        import copilot_channels as channels
        now = time.time()
        self._seed(kv, notify, now)
        monkeypatch.setattr(channels, "send", lambda *a, **k: (_ for _ in ()).throw(
            channels.ChannelError("502", retryable=True)))
        assert notify.tick_outbox(kv, "SK") == 0, "a failed delivery was counted as sent"
        assert kv.get(notify.DELIVERIES_COLL, "alert:r1:t1")["status"] == "failed"

    def test_crashed_sender_leaves_a_retryable_delivery(self, kv, notify, monkeypatch):
        """Failure halfway through: the send blew up in a way ChannelError doesn't
        model. The delivery must stay retryable, not vanish or stick."""
        import copilot_channels as channels
        now = time.time()
        self._seed(kv, notify, now)
        monkeypatch.setattr(channels, "send", lambda *a, **k: (_ for _ in ()).throw(
            RuntimeError("socket exploded")))
        notify.tick_outbox(kv, "SK")
        doc = kv.get(notify.DELIVERIES_COLL, "alert:r1:t1")
        assert doc["status"] == "failed" and doc["attempts"] == 1
        assert doc["next_attempt_at"] > now
        assert kv.get(notify.LEASES_COLL, "alert:r1:t1") is None, "lease was not released"

    # --- 4. old client vs new server ---------------------------------------
    def test_delivery_queued_before_the_endpoint_field_still_sends(self, kv, notify, monkeypatch):
        import copilot_channels as channels
        now = time.time()
        doc = self._seed(kv, notify, now)
        # A genuinely pre-multi-channel doc carries NEITHER field — back then
        # Feishu was the only channel, so nothing recorded which one to use.
        del doc["endpoint"]
        del doc["channel"]
        kv.upsert(notify.DELIVERIES_COLL, doc["_key"], doc)
        seen = []
        monkeypatch.setattr(channels, "send", lambda fields, body, **kw: seen.append(fields))
        notify.tick_outbox(kv, "SK")
        assert seen, "an in-flight delivery from the old schema was never sent"
        assert seen[0]["channel"] == "feishu"
        assert seen[0]["webhook_url"] == "https://hooks.example.com/x"
        assert kv.get(notify.DELIVERIES_COLL, "alert:r1:t1")["status"] == "sent"


# --------------------------------------------------------------------------- #
# 6. Stale client data — concurrent config writes must not lose an edit
# --------------------------------------------------------------------------- #

class TestNotifyConfigWrites:
    def _target(self, name):
        return {"name": name, "channel": "webhook", "periods": [],
                "webhook_url": "https://hooks.example.com/x",
                "alert_severity_threshold": "high", "enabled": True}

    def test_concurrent_target_creates_never_silently_drop_one(self, kv, notify):
        """Two admins adding a target at the same moment. Both reading the single
        config doc and writing back the whole targets[] loses one edit outright.
        With the write lock the loser is told to retry — a visible failure beats a
        silent one — so: every reported success is actually persisted."""
        def add(i):
            try:
                notify.upsert_target(kv, "SK", self._target(f"t{i}"))
                return "ok"
            except notify.ConfigBusy:
                return "busy"

        # Park every writer on its read of the single config doc, so they all
        # hold the same stale targets[] before any of them writes back.
        kv.rendezvous_on(notify.CONFIG_COLL, notify.CONFIG_KEY, 6)
        results, errors = _run_concurrently(add, 6)
        assert not any(errors), errors
        oks = sum(1 for r in results if r == "ok")
        stored = notify.get_config(kv)["targets"]
        assert len(stored) == oks, (
            f"{oks} writes reported success but {len(stored)} targets persisted")
        assert oks >= 1
        assert len({t["id"] for t in stored}) == len(stored), "duplicate target ids"

    def test_expired_config_lock_is_reclaimable_by_exactly_one(self, kv, notify):
        now = time.time()
        kv.insert_if_absent(notify.LEASES_COLL, notify._CONFIG_LOCK_KEY,
                            {"_key": notify._CONFIG_LOCK_KEY, "exp": now - 1, "ts": now - 100})

        def add(i):
            try:
                notify.upsert_target(kv, "SK", self._target(f"t{i}"))
                return "ok"
            except notify.ConfigBusy:
                return "busy"

        results, errors = _run_concurrently(add, 5)
        assert not any(errors), errors
        assert len(notify.get_config(kv)["targets"]) == sum(1 for r in results if r == "ok")

    def test_delete_removes_the_secret_only_after_the_config_write(self, kv, notify):
        import copilot_secrets
        notify.upsert_target(kv, "SK", {**self._target("a"), "secret": "s3cr3t"})
        tid = notify.get_config(kv)["targets"][0]["id"]
        assert copilot_secrets.get_secret("SK", notify._secret_key(tid)) == "s3cr3t"
        assert notify.delete_target(kv, "SK", tid) is True
        assert notify.get_config(kv)["targets"] == []
        assert copilot_secrets.get_secret("SK", notify._secret_key(tid)) is None

    def test_deleting_an_absent_target_is_a_no_op(self, kv, notify):
        assert notify.delete_target(kv, "SK", "nope") is False


# --------------------------------------------------------------------------- #
# 1 + 2 + 5. Report boundary: claimed once, crash-recoverable
# --------------------------------------------------------------------------- #

class TestReportBoundary:
    def test_boundary_generated_once_under_concurrent_ticks(self, kv, monkeypatch):
        import copilot_reports as reports
        gen = []
        lock = threading.Lock()

        def fake_generate(sk, period, now_epoch=None, **_):
            with lock:
                gen.append(period)
            time.sleep(0.1)
            return {"generated_at": "t", "start_at": "a", "end_at": "b",
                    "markdown": "#", "summary": {}}

        monkeypatch.setattr(reports, "generate", fake_generate)
        results, errors = _run_concurrently(lambda i, rs=_scheduler(): rs.generate_due(kv, "SK"), 6)
        assert not any(errors), errors
        assert sorted(gen) == sorted(set(gen)), f"a boundary generated twice: {gen}"
        assert len(gen) == len(reports.PERIODS)
        assert sum(len(r) for r in results) == len(reports.PERIODS)

    def test_crash_during_generation_is_retried_on_a_later_tick(self, kv, monkeypatch):
        """Process died mid-generate: the claim doc is stuck at `pending` and the
        except-branch never ran. A later tick must take it over, or that calendar
        boundary's report is lost forever."""
        import copilot_reports as reports
        now = time.time()
        period = "daily"
        key = reports.boundary_key(period, now)
        doc_id = f"{period}-{key}"
        kv.insert_if_absent(reports.REPORTS_COLL, doc_id, {
            "_key": doc_id, "period": period, "boundary_key": key,
            "status": "pending", "ts": now - _scheduler()._PENDING_STALE_S - 60})

        monkeypatch.setattr(reports, "generate", lambda sk, p, now_epoch=None, **_: {
            "generated_at": "t", "start_at": "a", "end_at": "b", "markdown": "#", "summary": {}})
        fired = _scheduler().generate_due(kv, "SK")
        assert period in fired
        assert kv.get(reports.REPORTS_COLL, doc_id)["status"] == "complete"

    def test_a_live_in_progress_generation_is_not_stolen(self, kv, monkeypatch):
        import copilot_reports as reports
        now = time.time()
        period = "daily"
        doc_id = f"{period}-{reports.boundary_key(period, now)}"
        kv.insert_if_absent(reports.REPORTS_COLL, doc_id, {
            "_key": doc_id, "period": period, "boundary_key": doc_id,
            "status": "pending", "ts": now - 10})     # started 10s ago, still running

        called = []
        monkeypatch.setattr(reports, "generate", lambda sk, p, now_epoch=None, **_: (
            called.append(p) or {"generated_at": "t", "markdown": "#", "summary": {}}))
        fired = _scheduler().generate_due(kv, "SK")
        assert period not in fired
        assert period not in called

    def test_a_completed_boundary_is_never_regenerated(self, kv, monkeypatch):
        import copilot_reports as reports
        now = time.time()
        period = "daily"
        doc_id = f"{period}-{reports.boundary_key(period, now)}"
        kv.insert_if_absent(reports.REPORTS_COLL, doc_id, {
            "_key": doc_id, "period": period, "status": "complete",
            "ts": now - 10_000})                      # old, but DONE

        called = []
        monkeypatch.setattr(reports, "generate", lambda sk, p, now_epoch=None, **_: (
            called.append(p) or {"generated_at": "t", "markdown": "#", "summary": {}}))
        _scheduler().generate_due(kv, "SK")
        assert period not in called

    def test_generation_failure_releases_the_claim_for_the_next_tick(self, kv, monkeypatch):
        import copilot_reports as reports
        now = time.time()
        doc_id = f"daily-{reports.boundary_key('daily', now)}"

        def boom(sk, period, now_epoch=None, **_):
            raise RuntimeError("splunkd search failed")

        monkeypatch.setattr(reports, "generate", boom)
        assert _scheduler().generate_due(kv, "SK") == []
        assert kv.get(reports.REPORTS_COLL, doc_id) is None, "empty placeholder left behind"


# --------------------------------------------------------------------------- #
# Provider health: read-modify-write under concurrency
# --------------------------------------------------------------------------- #

class TestProviderHealth:
    def test_consecutive_failures_accumulate_across_concurrent_requests(self, kv):
        """Each request snapshots health BEFORE its (slow) LLM call. Computing
        consec_failures from that stale snapshot made every concurrent failure
        write `1`, so the durable breaker never armed under real load."""
        import copilot_providers as prov

        class _Err(Exception):
            category = "timeout"

        stale = {}                       # every worker starts from the same snapshot
        for _ in range(prov.HEALTH_FAIL_THRESHOLD):
            prov.record_failure(kv, "p1", stale, _Err())

        doc = kv.get(prov.HEALTH_COLLECTION, "p1")
        assert doc["consec_failures"] == prov.HEALTH_FAIL_THRESHOLD
        assert prov.is_down(doc) is True

    def test_deterministic_errors_never_mark_a_provider_down(self, kv):
        import copilot_providers as prov

        class _Err(Exception):
            category = "auth"

        prov.record_failure(kv, "p1", {}, _Err())
        assert kv.get(prov.HEALTH_COLLECTION, "p1") is None

    def test_success_clears_a_down_provider(self, kv):
        import copilot_providers as prov

        class _Err(Exception):
            category = "server"

        for _ in range(prov.HEALTH_FAIL_THRESHOLD):
            prov.record_failure(kv, "p1", {}, _Err())
        assert prov.is_down(kv.get(prov.HEALTH_COLLECTION, "p1")) is True
        prov.mark_ok(kv, "p1", kv.get(prov.HEALTH_COLLECTION, "p1"))
        doc = kv.get(prov.HEALTH_COLLECTION, "p1")
        assert doc["consec_failures"] == 0 and prov.is_down(doc) is False
