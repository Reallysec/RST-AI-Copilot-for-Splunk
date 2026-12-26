# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""P2: ServiceNow / Jira ticket hand-off (copilot_tickets + the three handler entry points).

The HTTP leg is a fake `requests`; secrets and KV are in-memory. Pure shapes
(validation, ADF, severity mapping) are pinned by ee.tickets.demo() via
test_module_demos — here we cover the wiring: config save redacts the token,
create records the link, viewer is refused, unconfigured / disabled fail with
the right code.
"""
from __future__ import annotations

import json
import sys
import types

import pytest
import splunk.entity as entity

import copilot_notify
import copilot_notify_handler as NH
import copilot_incident_handler as IH
import copilot_investigate_handler as VH
import copilot_secrets
import copilot_tickets
from copilot_api_errors import ApiError
from ee_stub import set_license  # noqa: E402


def _ee():
    """Opening a ticket is Enterprise (ee/tickets.py): skipped in the open-source tree."""
    return pytest.importorskip("ee.tickets")


class _KV:
    def __init__(self):
        self.docs = {}

    def get(self, coll, key):
        return self.docs.get((coll, key))

    def upsert(self, coll, key, doc):
        self.docs[(coll, key)] = dict(doc)

    def insert(self, coll, doc):
        self.docs[(coll, doc["_key"])] = dict(doc)

    def insert_if_absent(self, coll, key, doc):
        if (coll, key) in self.docs:
            return False
        self.docs[(coll, key)] = dict(doc)
        return True

    def delete(self, coll, key):
        self.docs.pop((coll, key), None)

    def query(self, coll, query=None, sort=None, limit=200, skip=0, fields=None):
        rows = [d for (c, _), d in self.docs.items() if c == coll and all(d.get(k) == v for k, v in (query or {}).items())]
        return rows[:limit]


class _Conf:
    def __init__(self):
        self.data = {}

    def append(self, k, v):
        self.data[k] = v


SNOW = {"provider": "servicenow", "base_url": "https://acme.service-now.com", "username": "svc", "token": "pw"}
JIRA = {"provider": "jira", "base_url": "https://acme.atlassian.net", "username": "a@x.com",
        "project_key": "SEC", "token": "tok"}


@pytest.fixture
def env(monkeypatch):
    kv = _KV()
    secrets = {}
    monkeypatch.setattr(copilot_secrets, "store_secret", lambda sk, k, v: secrets.__setitem__(k, v) or True)
    monkeypatch.setattr(copilot_secrets, "get_secret", lambda sk, k: secrets.get(k))
    monkeypatch.setattr(copilot_secrets, "delete_secret", lambda sk, k: secrets.pop(k, None) or True)
    monkeypatch.setattr(copilot_tickets, "conf", lambda: {"enabled": "1"})
    calls = []
    m = types.ModuleType("requests")

    class RequestException(Exception):
        pass

    class Resp:
        def __init__(self, status, body):
            self.status_code, self.text = status, json.dumps(body)

        def json(self):
            return json.loads(self.text)

    def request(method, url, **kw):
        calls.append((method, url, kw))
        if url.endswith("/rest/api/3/myself"):
            return Resp(200, {"displayName": "Copilot Bot"})
        if url.endswith("/rest/api/3/issue"):
            return Resp(201, {"id": "10001", "key": "SEC-42"})
        if "/api/now/table/incident" in url and method == "GET":
            return Resp(200, {"result": [{"sys_id": "x"}]})
        if "/api/now/table/incident" in url:
            return Resp(201, {"result": {"sys_id": "abc123", "number": "INC0010001"}})
        return Resp(404, {})

    m.RequestException, m.request = RequestException, request
    monkeypatch.setitem(sys.modules, "requests", m)
    return kv, secrets, calls


def _handler(cls, monkeypatch, caps, kv, args):
    monkeypatch.setattr(entity, "getEntities", lambda *a, **k: {"c": {"capabilities": list(caps), "roles": ["user"]}})
    h = cls.__new__(cls)
    h.getSessionKey = lambda: "sk"
    h.userName = "alice"
    h.callerArgs = type("A", (), {"data": {k: [v] for k, v in args.items()}})()
    set_license(monkeypatch, None)       # entitled; the gate itself is covered in tests/ee/test_license_gate.py
    return h


def _code(e):
    return json.loads(str(e))["code"]


def test_save_tickets_stores_token_in_secrets_and_redacts(env):
    kv, secrets, _ = env
    cfg = copilot_notify.save_tickets(kv, "sk", JIRA)
    assert cfg["tickets"] == {"provider": "jira", "base_url": "https://acme.atlassian.net", "username": "a@x.com",
                              "project_key": "SEC", "issue_type": "Task", "token_set": True}
    assert secrets[copilot_tickets.TOKEN_KEY] == "tok"
    raw = kv.get(copilot_notify.CONFIG_COLL, copilot_notify.CONFIG_KEY)["tickets"]
    assert "token" not in raw
    # blank token on re-save keeps the stored one; clear_token wipes it
    assert copilot_notify.save_tickets(kv, "sk", {**JIRA, "token": ""})["tickets"]["token_set"] is True
    assert copilot_notify.save_tickets(kv, "sk", {**JIRA, "token": "", "clear_token": True})["tickets"]["token_set"] is False
    assert copilot_tickets.TOKEN_KEY not in secrets


def test_save_rejects_host_outside_allowlist(env):
    kv, _, _ = env
    with pytest.raises(ValueError):
        copilot_notify.save_tickets(kv, "sk", {**SNOW, "base_url": "https://evil.example"})


@pytest.mark.needs_ee
def test_unconfigured_and_disabled_codes(env, monkeypatch):
    kv, _, _ = env
    h = _handler(NH.CopilotNotifyHandler, monkeypatch, {"copilot_use", "copilot_write"}, kv,
                 {"op": "create_ticket", "title": "t", "markdown": "m", "severity": "high", "ref": "r1"})
    monkeypatch.setattr(NH, "KVStore", lambda sk: kv)
    with pytest.raises(ApiError) as ei:
        h.handleCreate({"result": _Conf()})
    assert _code(ei.value) == "tickets_not_configured"
    copilot_notify.save_tickets(kv, "sk", SNOW)
    monkeypatch.setattr(copilot_tickets, "conf", lambda: {"enabled": "0"})
    with pytest.raises(ApiError) as ei:
        h.handleCreate({"result": _Conf()})
    assert _code(ei.value) == "tickets_disabled"


@pytest.mark.needs_ee
def test_create_servicenow_records_link_and_audits(env, monkeypatch):
    kv, _, calls = env
    copilot_notify.save_tickets(kv, "sk", SNOW)
    audits = []
    monkeypatch.setattr(NH, "audit_record", lambda *a, **k: audits.append((a, k)))
    monkeypatch.setattr(NH, "KVStore", lambda sk: kv)
    h = _handler(NH.CopilotNotifyHandler, monkeypatch, {"copilot_use", "copilot_write"}, kv,
                 {"op": "create_ticket", "kind": "report", "title": "Daily report", "markdown": "# R\n\nbody",
                  "severity": "medium", "ref": "rep-1", "links": json.dumps({"Copilot": "https://s/#/reports"})})
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    t = json.loads(conf["result"].data["ticket"])
    assert t["key"] == "INC0010001" and t["url"].endswith("incident.do?sys_id=abc123") and t["ref"] == "rep-1"
    method, url, kw = [c for c in calls if c[0] == "POST"][0]
    assert url == "https://acme.service-now.com/api/now/table/incident"
    assert kw["json"]["urgency"] == "2" and "Copilot: https://s/#/reports" in kw["json"]["description"]
    assert kw["headers"]["Authorization"].startswith("Basic ") and kw["allow_redirects"] is False
    assert audits[0][0][0] == "ticket_create" and audits[0][1]["key"] == "INC0010001"
    # the link is queryable by ref (what the UI shows as "已关联工单")
    assert copilot_tickets.list_for(kv, "rep-1")[0]["key"] == "INC0010001"
    assert copilot_tickets.list_for(kv, "other") == []


@pytest.mark.needs_ee
def test_ticket_body_masked_per_masking_mode(env, monkeypatch):
    import copilot_config
    kv, _, calls = env
    copilot_notify.save_tickets(kv, "sk", SNOW)
    monkeypatch.setattr(NH, "KVStore", lambda sk: kv)
    monkeypatch.setattr(copilot_config, "get_masking_mode", lambda sk: "cloud")
    h = _handler(NH.CopilotNotifyHandler, monkeypatch, {"copilot_use", "copilot_write"}, kv,
                 {"op": "create_ticket", "title": "Brute force from 10.1.2.3", "severity": "high",
                  "markdown": "src 10.1.2.3 user bob@corp.com", "ref": "r1"})
    h.handleCreate({"result": _Conf()})
    body = [c for c in calls if c[0] == "POST"][0][2]["json"]
    assert "10.1.2.3" not in json.dumps(body) and "bob@corp.com" not in json.dumps(body)


def test_alert_notify_fails_closed_when_masking_breaks(monkeypatch):
    import copilot_masking
    monkeypatch.setattr(copilot_masking, "mask_doc", lambda d, m: (_ for _ in ()).throw(RuntimeError("x")))
    monkeypatch.setattr(copilot_notify, "_read_config", lambda kv: {})
    monkeypatch.setattr(copilot_notify, "_targets_for_alert", lambda cfg, sev: [{"channel": "webhook"}])
    sent = []
    monkeypatch.setattr(copilot_notify, "enqueue", lambda *a, **k: sent.append(a) or True)
    assert copilot_notify.dispatch_alert(None, "sk", {"severity": "high", "title": "10.1.2.3"}, "r") == 0
    assert sent == []


@pytest.mark.needs_ee
def test_tickets_test_is_admin_only_and_reports_identity(env, monkeypatch):
    kv, _, _ = env
    copilot_notify.save_tickets(kv, "sk", JIRA)
    monkeypatch.setattr(NH, "KVStore", lambda sk: kv)
    h = _handler(NH.CopilotNotifyHandler, monkeypatch, {"copilot_use", "copilot_write"}, kv, {"op": "tickets_test"})
    with pytest.raises(ApiError) as ei:
        h.handleCreate({"result": _Conf()})
    assert _code(ei.value) == "forbidden"
    h = _handler(NH.CopilotNotifyHandler, monkeypatch, {"copilot_use", "copilot_write", "copilot_admin"}, kv, {"op": "tickets_test"})
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    assert conf["result"].data["ok"] == "true" and conf["result"].data["detail"] == "Copilot Bot"


def test_viewer_cannot_open_tickets(env, monkeypatch):
    kv, _, calls = env
    copilot_notify.save_tickets(kv, "sk", JIRA)
    monkeypatch.setattr(NH, "KVStore", lambda sk: kv)
    h = _handler(NH.CopilotNotifyHandler, monkeypatch, {"copilot_use"}, kv,
                 {"op": "create_ticket", "title": "t", "markdown": "m"})
    with pytest.raises(ApiError) as ei:
        h.handleCreate({"result": _Conf()})
    assert _code(ei.value) == "forbidden" and not [c for c in calls if c[0] == "POST"]


@pytest.mark.needs_ee
def test_investigate_create_ticket_renders_report_and_uses_jira(env, monkeypatch):
    kv, _, calls = env
    copilot_notify.save_tickets(kv, "sk", JIRA)
    monkeypatch.setattr(NH, "KVStore", lambda sk: kv)
    monkeypatch.setattr(VH, "KVStore", lambda sk: kv)
    monkeypatch.setattr(NH, "audit_record", lambda *a, **k: None)
    inv = {"alert_type": "SSH brute-force", "severity": "high", "summary": "120 failures from 10.0.0.5",
           "recommended_actions": ["block 10.0.0.5"], "timeline": [], "attack_chain": []}
    h = _handler(VH.CopilotInvestigateHandler, monkeypatch, {"copilot_use", "copilot_write"}, kv,
                 {"op": "create_ticket", "investigation": json.dumps(inv), "ref": "inv-1"})
    conf = {"result": _Conf()}
    h.handleCreate(conf)
    t = json.loads(conf["result"].data["ticket"])
    assert t["key"] == "SEC-42" and t["url"] == "https://acme.atlassian.net/browse/SEC-42" and t["kind"] == "investigation"
    body = [c for c in calls if c[0] == "POST"][0][2]["json"]["fields"]
    assert body["summary"] == "[HIGH] SSH brute-force" and body["priority"]["name"] == "High"
    # server-side rendered incident report went into the ADF description
    text = json.dumps(body["description"], ensure_ascii=False)
    assert "120 failures from 10.0.0.x" in text and "block 10.0.0.x" in text and "10.0.0.5" not in text


@pytest.mark.needs_ee
def test_incident_create_ticket_needs_the_ticketing_entitlement(env, monkeypatch):
    """Ticketing is an enterprise capability, so the shared create_ticket helper
    gates it — whichever page the ticket is opened from."""
    kv, _, calls = env
    copilot_notify.save_tickets(kv, "sk", SNOW)
    monkeypatch.setattr(NH, "KVStore", lambda sk: kv)
    monkeypatch.setattr(IH, "KVStore", lambda sk: kv)
    monkeypatch.setattr(NH, "audit_record", lambda *a, **k: None)

    def _h():
        return _handler(IH.CopilotIncidentHandler, monkeypatch, {"copilot_use", "copilot_write"}, kv,
                        {"op": "create_ticket", "title": "Weekly report", "markdown": "# W",
                         "severity": "low", "ref": "rep-w"})

    denied = _h()
    set_license(monkeypatch, {"features": ["alert_investigation"]})
    with pytest.raises(ApiError) as ei:
        denied.handleCreate({"result": _Conf()})
    assert _code(ei.value) == "feature_sealed"
    assert not [c for c in calls if c[0] == "POST"]

    allowed = _h()
    set_license(monkeypatch, {"features": ["ticketing"]})
    conf = {"result": _Conf()}
    allowed.handleCreate(conf)
    assert json.loads(conf["result"].data["ticket"])["kind"] == "report"
    assert [c for c in calls if c[0] == "POST"][0][2]["json"]["urgency"] == "3"


@pytest.mark.needs_ee
def test_auth_failure_maps_to_code(env, monkeypatch):
    kv, _, _ = env
    copilot_notify.save_tickets(kv, "sk", SNOW)
    monkeypatch.setattr(NH, "KVStore", lambda sk: kv)

    class Resp:
        status_code, text = 401, ""

    sys.modules["requests"].request = lambda *a, **k: Resp()
    h = _handler(NH.CopilotNotifyHandler, monkeypatch, {"copilot_use", "copilot_write"}, kv,
                 {"op": "create_ticket", "title": "t", "markdown": "m"})
    with pytest.raises(ApiError) as ei:
        h.handleCreate({"result": _Conf()})
    assert _code(ei.value) == "ticket_auth_failed"


def _adf_text(node):
    return node.get("text", "") + "".join(_adf_text(c) for c in node.get("content", []))


@pytest.mark.parametrize("cfg,limit", [(SNOW, 4000), (JIRA, 32000)])
def test_body_clipped_per_provider_keeping_links(cfg, limit):
    links = {"Copilot": "https://s/app/#/alerts?a=1"}
    _, body = _ee().create_request(cfg, title="t", description_md="x" * 50000,
                                             severity="low", links=links)
    text = body["description"] if cfg is SNOW else _adf_text(body["fields"]["description"])
    assert "（已截断）" in text and "Copilot: https://s/app/#/alerts?a=1" in text
    assert len(text) <= limit
    _, body = _ee().create_request(cfg, title="t", description_md="x" * 100,
                                             severity="low", links=links)
    small = body["description"] if cfg is SNOW else _adf_text(body["fields"]["description"])
    assert "（已截断）" not in small


def _fake_request(monkeypatch, answers, calls):
    """requests.request answering from `answers` (status, body) in order."""
    class Resp:
        def __init__(self, status, body):
            self.status_code, self.text = status, json.dumps(body)

        def json(self):
            return json.loads(self.text)

    def request(method, url, **kw):
        calls.append((method, url, json.loads(json.dumps(kw.get("json")))))
        return Resp(*answers.pop(0))

    m = types.ModuleType("requests")
    m.RequestException = type("RequestException", (Exception,), {})
    m.request = request
    monkeypatch.setitem(sys.modules, "requests", m)


def test_jira_retries_without_fields_missing_from_create_screen(monkeypatch):
    calls = []
    rejected = {"errorMessages": [], "errors": {
        "priority": "Field 'priority' cannot be set. It is not on the appropriate screen, or unknown."}}
    _fake_request(monkeypatch, [(400, rejected), (201, {"id": "1", "key": "SEC-1"})], calls)
    doc = _ee().create(_KV(), JIRA, "tok", kind="investigation", title="t", description_md="b",
                                 severity="high", ref="r", user="u", c={})
    assert doc["key"] == "SEC-1" and len(calls) == 2
    assert "priority" in calls[0][2]["fields"] and "priority" not in calls[1][2]["fields"]
    assert calls[1][2]["fields"]["labels"]  # only the rejected field goes


def test_jira_other_400_is_not_retried(monkeypatch):
    calls = []
    _fake_request(monkeypatch, [(400, {"errors": {"priority": "x", "issuetype": "invalid"}})], calls)
    with pytest.raises(copilot_tickets.TicketError):
        _ee().create(_KV(), JIRA, "tok", kind="k", title="t", description_md="b",
                               severity="high", ref="r", user="u", c={})
    assert len(calls) == 1


def test_jira_data_center_uses_v2_wiki_and_bearer_pat(monkeypatch):
    calls, seen = [], []
    _fake_request(monkeypatch, [(201, {"id": "1", "key": "OPS-9"})], calls)
    real = sys.modules["requests"].request
    sys.modules["requests"].request = lambda m, u, **kw: seen.append(kw["headers"]) or real(m, u, **kw)
    dc = {**JIRA, "base_url": "https://jira.corp.example", "username": "", "project_key": "OPS"}
    doc = _ee().create(_KV(), dc, "pat", kind="k", title="t", description_md="# Head\n**x**",
                                 severity="low", ref="r", user="u", c={"allowed_hosts": "jira.corp.example"})
    assert calls[0][1] == "https://jira.corp.example/rest/api/2/issue"
    assert calls[0][2]["fields"]["description"] == "h1. Head\n*x*"
    assert seen[0]["Authorization"] == "Bearer pat"
    assert doc["url"] == "https://jira.corp.example/browse/OPS-9"


def test_jira_wiki_escapes_macros_and_brackets_keeps_links():
    wiki = _ee().md_to_wiki('## {x}\n{"a": [1]} see [run](https://h/p?q=1)\n```\n{k}\n```')
    assert wiki == 'h2. \\{x}\n\\{"a": \\[1]} see [run|https://h/p?q=1]\n{code}\n{k}\n{code}'


def test_servicenow_body_has_no_non_ootb_choice_values():
    cfg = copilot_tickets.validate_config(SNOW)
    _, body = _ee().create_request(cfg, title="t", description_md="b", severity="high")
    assert "category" not in body and "contact_type" not in body


def test_jira_wiki_escapes_table_rows_and_in_word_markers_but_not_urls():
    wiki = _ee().md_to_wiki(
        "| a | b |\nuser_name_x on web-01-prod\n- Copilot: https://s/my_app/x-y?a=1\nsee [a_b](https://h/c_d)\n```\n| raw_x |\n```")
    assert wiki.split("\n") == [
        r"\| a | b |",
        r"user\_name\_x on web-01-prod",
        r"- Copilot: https://s/my_app/x-y?a=1",
        r"see [a\_b|https://h/c_d]",
        "{code}", "| raw_x |", "{code}"]


def test_jira_wiki_escapes_underline_and_superscript_markers():
    assert _ee().md_to_wiki("+x+ and x^2^ but a + b") == r"\+x\+ and x\^2\^ but a + b"


def test_jira_wiki_leaves_in_word_dashes_but_neutralizes_strike():
    assert _ee().md_to_wiki("on 2026-10-09 -gone- and -a-b-") == r"on 2026-10-09 \-gone\- and \-a-b\-"


def test_jira_wiki_neutralizes_markers_next_to_punctuation_and_urls():
    # in-word dashes beside _ / ( ) / a URL could still open or close -strike-
    wiki = _ee().md_to_wiki("_-x-_ -(y)- ~sub~ a - b -https://h/z-")
    assert wiki == r"\_\-x\-\_ \-(y)\- \~sub\~ a - b \-https://h/z-"


def test_jira_wiki_escapes_images_and_line_start_blocks():
    assert _ee().md_to_wiki("!https://evil/p.png! Alert!") == r"\!https://evil/p.png! Alert\!"
    assert _ee().md_to_wiki("h1. x\nbq. y") == "\\h1. x\n\\bq. y"


def test_jira_wiki_code_fence_cannot_be_closed_from_inside():
    wiki = _ee().md_to_wiki("```\n{code}\n!https://evil/p.png!\n```")
    assert wiki.split("\n") == ["{code}", "{ code}", "!https://evil/p.png!", "{code}"]


def test_jira_cloud_gateway_is_cloud_without_browse_link():
    gw = {**JIRA, "base_url": "https://api.atlassian.com/ex/jira/1234-abcd"}
    cfg = copilot_tickets.validate_config(gw, "api.atlassian.com")
    assert copilot_tickets.jira_cloud(cfg["base_url"])
    url, body = _ee().create_request(cfg, title="t", description_md="b", severity="low")
    assert url == "https://api.atlassian.com/ex/jira/1234-abcd/rest/api/3/issue"
    assert body["fields"]["description"]["type"] == "doc"
    assert _ee().parse_create(cfg, {"id": "1", "key": "SEC-1"})["url"] == ""
    # some other api.atlassian.com path is not the Jira gateway
    assert not copilot_tickets.jira_cloud("https://api.atlassian.com/ex/confluence/x")


def test_adf_keeps_bold_and_links_as_marks():
    adf = _ee().md_to_adf("a **b** c [run](https://h/p) **\nx")
    assert adf["content"][0]["content"] == [
        {"type": "text", "text": "a "},
        {"type": "text", "text": "b", "marks": [{"type": "strong"}]},
        {"type": "text", "text": " c "},
        {"type": "text", "text": "run", "marks": [{"type": "link", "attrs": {"href": "https://h/p"}}]},
        {"type": "text", "text": " "},
        {"type": "hardBreak"},
        {"type": "text", "text": "x"}]


def test_adf_heading_has_no_raw_bold_markers():
    adf = _ee().md_to_adf("## **结论** x\n# **")
    assert adf["content"][0]["content"] == [
        {"type": "text", "text": "结论", "marks": [{"type": "strong"}]}, {"type": "text", "text": " x"}]
    assert adf["content"][1]["content"] == [{"type": "text", "text": " "}]
