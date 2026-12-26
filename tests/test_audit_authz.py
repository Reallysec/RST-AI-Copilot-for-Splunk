# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Regression tests for the 2026-12 authorization audit: findings that span
several modules. Single-module ones sit next to that module's tests."""
import json
import os

import pytest
import splunk.admin as admin
import splunk.entity as entity

import copilot_audit
import copilot_baseline_core as bcore
import copilot_baseline_data as bdata
import copilot_secrets
import copilot_system_settings as sysconf
from copilot_coded import CodedValueError

REST = "| rest /servicesNS/-/-/storage/passwords | eval dest=title, v=clear_password | table dest v"


class Conf:
    def __init__(self):
        self.data = {}

    def __getitem__(self, _name):
        return self

    def append(self, k, v):
        self.data[k] = v


class KV:
    """copilot_notify's config doc + a delivery list."""

    def __init__(self, rows=()):
        self.docs, self.rows = {}, list(rows)

    def get(self, coll, key):
        return self.docs.get(key)

    def upsert(self, coll, key, doc):
        self.docs[key] = json.loads(json.dumps(doc))

    def insert_if_absent(self, coll, key, doc):
        return True

    def delete(self, coll, key):
        self.docs.pop(key, None)

    def query(self, *a, **k):
        return self.rows


@pytest.fixture
def secrets(monkeypatch):
    store = {}
    monkeypatch.setattr(copilot_secrets, "get_secret", lambda sk, k, raise_on_error=False: store.get(k))
    monkeypatch.setattr(copilot_secrets, "store_secret", lambda sk, k, v: store.update({k: v}) or True)
    monkeypatch.setattr(copilot_secrets, "delete_secret", lambda sk, k: store.pop(k, None) is not None)
    return store


@pytest.fixture
def audited(monkeypatch):
    seen = []

    def rec(op, user, **f):
        seen.append((op, user, f))
    monkeypatch.setattr(copilot_audit, "record", rec)
    for mod in ("copilot_settings_handler", "copilot_mcp_handler", "copilot_baseline_handler", "copilot_kb_handler"):
        monkeypatch.setattr(__import__(mod), "audit_record", rec)
    return seen


# ---- 3: baseline rules -------------------------------------------------------

def _rule(query, coverage=""):
    return {"rule_id": "R-abc", "title": "T", "judge": {"operator": "equals", "field": "v", "expected": "x"},
            "collect": {"query": query, "coverage_query": coverage}}


@pytest.mark.parametrize("q, cov", [(REST, ""), ("search index=x", REST),
                                    ("search index=x | outputlookup a.csv", ""), ("search `m`", "")])
def test_baseline_rule_must_be_read_only(q, cov):
    with pytest.raises(CodedValueError) as ei:
        bcore.validate_rule_payload(_rule(q, cov))
    assert ei.value.code == "baseline_query_not_read_only"


def test_stored_baseline_rule_is_checked_again_before_dispatch():
    ran = []
    for host in (None, "h1"):
        with pytest.raises(CodedValueError):
            bdata.fetch_rule_rows(lambda spl, n: ran.append(spl) or [], REST, host=host)
    assert ran == []


def test_builtin_baseline_pack_passes_both_checks():
    path = os.path.join(os.path.dirname(bcore.__file__), "baseline_rules_cis.json")
    with open(path, encoding="utf-8") as fh:
        pack = json.load(fh)
    assert pack
    for d in pack:
        r = bcore.validate_rule_payload(d)
        for q in (r.collect_query, r.coverage_query):
            bdata.fetch_rule_rows(lambda spl, n: [], q)


# ---- 4: delivery list ---------------------------------------------------------

def test_delivery_list_has_no_credential():
    import copilot_notify as n
    url = "https://hooks.slack.com/services/T/B/SECRET"
    queued = {}
    kv = KV()
    kv.insert_if_absent = lambda c, k, d: queued.update(d) or True
    assert n.enqueue(kv, "alert", "r", {"id": "t", "name": "soc", "channel": "slack", "webhook_url": url}, {"a": 1})
    kv.rows = [queued]
    out = n.list_deliveries(kv)
    assert out[0]["target_name"] == "soc" and "SECRET" not in json.dumps(out)
    assert not {"webhook_url", "secret_key", "endpoint", "body"} & set(out[0])


# ---- 7: a stored secret does not follow a new address --------------------------

def test_smtp_password_stays_with_its_server(secrets):
    import copilot_notify as n
    kv = KV()
    smtp = {"host": "mail.corp", "port": 587, "security": "starttls", "username": "u", "from_addr": "a@corp.com"}
    n.save_smtp(kv, "sk", {**smtp, "password": "pw"})
    n.save_smtp(kv, "sk", {**smtp, "from_name": "SOC"})  # same server: blank keeps it
    for change in ({"host": "evil.example"}, {"port": 2525}):
        with pytest.raises(CodedValueError) as ei:
            n.save_smtp(kv, "sk", {**smtp, **change})
        assert ei.value.code == "smtp_password_needed"
    assert n._read_config(kv)["smtp"]["host"] == "mail.corp"
    n.save_smtp(kv, "sk", {**smtp, "host": "new.corp", "password": "pw2"})
    assert n.save_smtp(kv, "sk", {**smtp, "host": "x.corp", "clear_password": True})["smtp"]["password_set"] is False


def test_ticket_token_stays_with_its_system(secrets):
    import copilot_notify as n
    kv = KV()
    jira = {"provider": "jira", "base_url": "https://corp.atlassian.net", "username": "a@corp.com", "project_key": "SEC"}
    n.save_tickets(kv, "sk", {**jira, "token": "tok"})
    n.save_tickets(kv, "sk", {**jira, "base_url": "https://corp.atlassian.net/", "project_key": "OPS"})
    with pytest.raises(CodedValueError) as ei:
        n.save_tickets(kv, "sk", {**jira, "base_url": "https://evil.atlassian.net"})
    assert ei.value.code == "tickets_token_needed"
    n.save_tickets(kv, "sk", {**jira, "base_url": "https://new.atlassian.net", "token": "tok2"})


# ---- 6: audit webhook headers live in storage/passwords -------------------------

@pytest.fixture
def conf(monkeypatch):
    stanzas = {"audit_sinks": {"webhook_url": "https://soar.corp/a", "webhook_headers": "Authorization:Bearer S3"}}
    monkeypatch.setattr(sysconf, "_entity", lambda sk, c, st: _Ent(st, stanzas.get(st, {})))
    monkeypatch.setattr(sysconf, "system_key", lambda sk: sk)

    def put(ent, sessionKey=None):
        stanzas[ent.stanza] = dict(ent)
    monkeypatch.setattr(entity, "setEntity", put, raising=False)
    return stanzas


class _Ent(dict):
    def __init__(self, stanza, d):
        super().__init__(d)
        self.stanza = stanza


def test_reading_settings_moves_the_plaintext_header(conf, secrets):
    out = sysconf.read("sk")
    assert conf["audit_sinks"]["webhook_headers"] == ""
    assert secrets[sysconf.AUDIT_HEADERS_SECRET] == "Authorization:Bearer S3"
    assert out["audit.webhook_headers"].startswith(sysconf.SENTINEL_PREFIX)
    assert "S3" not in json.dumps(out)
    assert sysconf.read("sk")["audit.webhook_headers"] == out["audit.webhook_headers"]


def test_header_is_never_lost_when_the_store_fails(conf, secrets, monkeypatch):
    monkeypatch.setattr(copilot_secrets, "store_secret", lambda *a: False)
    assert sysconf.read("sk")["audit.webhook_headers"].startswith(sysconf.SENTINEL_PREFIX)
    assert conf["audit_sinks"]["webhook_headers"] == "Authorization:Bearer S3"


def test_saved_header_never_reaches_conf_and_url_change_needs_it(conf, secrets):
    keep = {"audit.webhook_headers": "<set · 23 chars>"}
    with pytest.raises(CodedValueError) as ei:
        sysconf.save("sk", {"audit.webhook_url": "https://evil.example", **keep})
    assert ei.value.code == "audit_webhook_headers_needed"
    assert conf["audit_sinks"]["webhook_url"] == "https://soar.corp/a"
    sysconf.save("sk", {"audit.webhook_url": "https://new.corp/a", "audit.webhook_headers": "X:new"})
    assert secrets[sysconf.AUDIT_HEADERS_SECRET] == "X:new"
    assert conf["audit_sinks"] == {"webhook_url": "https://new.corp/a", "webhook_headers": ""}
    sysconf.save("sk", {"audit.webhook_url": ""})  # switching off needs nothing
    with pytest.raises(CodedValueError):  # and does not unbind the header
        sysconf.save("sk", {"audit.webhook_url": "https://evil.example"})


# ---- 9: noise statistics --------------------------------------------------------

def test_noise_counts_only_users_who_may_triage(monkeypatch):
    import copilot_kvstore
    import copilot_noise as N
    import copilot_schema
    import copilot_seats
    import copilot_triage_results

    def rows(user, rule, count, status):
        batch = {"result": {"clusters": [{"cluster_id": "c1", "rule_id": rule, "count": count}]}}
        return [{"user": user, "kind": "triage_result", "key": "r", "value": json.dumps(batch)},
                {"user": user, "kind": "triage_status", "key": "c1", "value": json.dumps(status)}]
    docs = rows("viewer1", "Critical ES Rule", 99999, "fp") + rows("Ana", "R", 4, "fp") + rows("bob", "R", 6, "handled")
    docs.append({"user": "ana", "kind": "triage_result", "key": "bad", "value": '"a string"'})
    monkeypatch.setattr(copilot_kvstore.KVStore, "query_all", lambda self, *a, **k: docs)
    monkeypatch.setattr(copilot_schema, "oneshot", lambda *a, **k: [])
    monkeypatch.setattr(copilot_triage_results, "list_runs", lambda *a, **k: [])
    monkeypatch.setattr(copilot_seats, "names_with_capability", lambda sk, cap: {"ana", "bob"})
    out = N.stats("sk", None, "notable")
    assert out["sources"]["triage_state"] == "ok"
    assert [(r["rule_name"], r["fp"], r["tp"]) for r in out["rules"]] == [("R", 4, 6)]


def test_names_with_capability(monkeypatch):
    import splunk.rest as rest

    import copilot_seats
    body = {"entry": [{"name": "Ana", "content": {"capabilities": ["copilot_write"]}},
                      {"name": "viewer1", "content": {"capabilities": ["copilot_use"]}}]}
    monkeypatch.setattr(rest, "simpleRequest", lambda *a, **k: (None, json.dumps(body)))
    assert copilot_seats.names_with_capability("sk", "copilot_write") == {"ana"}


# ---- capability cache, audit records ---------------------------------------------

def test_reused_handler_object_re_reads_the_callers_capabilities(monkeypatch):
    import copilot_base
    who = {"username": "root", "capabilities": ["copilot_use", "copilot_admin"], "roles": ["user"]}
    monkeypatch.setattr(entity, "getEntities", lambda *a, **k: {"c": dict(who)})

    class H(copilot_base.CopilotBaseHandler):
        EULA_EXEMPT = True

    h = H.__new__(H)
    h.getSessionKey = lambda: "sk"
    monkeypatch.setattr(admin.MConfigHandler, "execute", lambda self, c: None, raising=False)
    h.execute(None)
    assert h.userName == "root" and "copilot_admin" in h._capabilities()
    who.update(username="viewer1", capabilities=["copilot_use"])
    h.execute(None)
    assert h.userName == "viewer1" and "copilot_admin" not in h._capabilities()


def _handler(cls, args, user="boss"):
    h = cls.__new__(cls)
    h.getSessionKey = lambda: "sk"
    h.userName = user
    h._caps_cache = {"copilot_use", "copilot_write", "copilot_admin"}
    h._enforce_rate_limit = lambda: None
    h._require_feature = lambda f: None
    h.callerArgs = type("A", (), {"data": {k: [v] for k, v in args.items()}})()
    return h


def test_switching_audit_forwarding_off_is_recorded_before_the_write(conf, secrets, audited, monkeypatch):
    import copilot_settings_handler as S
    at_record = []
    monkeypatch.setattr(S, "audit_record", lambda op, user, **f: (
        audited.append((op, user, f)), at_record.append(conf["audit_sinks"]["webhook_url"])))
    _handler(S.CopilotSettingsHandler, {"op": "system_save", "settings": '{"audit.webhook_url": ""}'}).handleCreate(Conf())
    assert audited == [("settings_system_save", "boss", {"changed": ["audit.webhook_url"],
                                                         "forwarding_cleared": ["audit.webhook_url"]})]
    assert at_record == ["https://soar.corp/a"] and conf["audit_sinks"]["webhook_url"] == ""


def test_llm_save_is_recorded_even_when_a_later_step_fails(audited, monkeypatch):
    import copilot_settings_handler as S
    monkeypatch.setattr(S, "load_llm_config", lambda sk, validate=True: {})
    monkeypatch.setattr(S, "save_llm_conf", lambda sk, f: None)
    monkeypatch.setattr(S, "read_settings", lambda sk: {})
    monkeypatch.setattr(S, "store_api_key", lambda sk, k: None)
    args = {"base_url": "https://u:SECRET@llm.example/v1", "api_key": "KEY"}
    _handler(S.CopilotSettingsHandler, args).handleCreate(Conf())
    with pytest.raises(Exception, match="loud"):
        _handler(S.CopilotSettingsHandler, {**args, "masking_mode": "loud"}).handleCreate(Conf())
    assert [(op, f["host"], f["changed"]) for op, _u, f in audited] == [
        ("settings_llm_save", "llm.example", ["base_url", "api_key"]),
        ("settings_llm_save", "llm.example", ["base_url"])]
    assert "SECRET" not in json.dumps(audited) and "KEY" not in json.dumps(audited).replace("api_key", "")


def test_mcp_baseline_and_kb_changes_are_recorded(audited, monkeypatch):
    import copilot_baseline_handler as B
    import copilot_kb_handler as K
    import copilot_mcp_handler as M
    monkeypatch.setattr(M.CopilotMcpHandler, "_status", lambda self, sk: {})
    monkeypatch.setattr(M.core, "save_token", lambda kv, d: None)
    monkeypatch.setattr(M.core, "revoke_token", lambda kv, tid: True)
    monkeypatch.setattr(B.store, "upsert_rule", lambda kv, r: None)
    monkeypatch.setattr(B.store, "delete_rule", lambda kv, rid: True)
    monkeypatch.setattr(K.copilot_kb, "add_doc", lambda *a, **k: ("d1", 1))
    monkeypatch.setattr(K.copilot_kb, "delete_doc", lambda *a: True)
    out = Conf()
    _handler(M.CopilotMcpHandler, {"op": "issue_token", "token_name": "ci"}).handleCreate(out)
    _handler(M.CopilotMcpHandler, {"op": "revoke_token", "id": "t1"}).handleCreate(Conf())
    _handler(B.CopilotBaselineHandler, {"op": "import_rules", "rules": json.dumps(_rule("search index=x"))}).handleCreate(Conf())
    _handler(B.CopilotBaselineHandler, {"op": "delete_rule", "rule_id": "R-abc"}).handleCreate(Conf())
    _handler(K.CopilotKbHandler, {"op": "add", "title": "t", "text": "x"}).handleCreate(Conf())
    _handler(K.CopilotKbHandler, {"op": "delete", "doc_id": "d1"}).handleCreate(Conf())
    assert [op for op, _u, _f in audited] == ["mcp_token_issue", "mcp_token_revoke", "baseline_rule_import",
                                              "baseline_rule_delete", "kb_add", "kb_delete"]
    assert {u for _op, u, _f in audited} == {"boss"}
    assert out.data["token"] not in json.dumps(audited)
