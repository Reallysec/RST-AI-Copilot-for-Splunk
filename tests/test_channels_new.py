# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""P2: Slack Block Kit / Teams Adaptive Card payloads and their send-time verdicts.

The card shapes are pure (copilot_channels renders without Splunk); the HTTP
leg is exercised against a fake `requests` so the success / retry / reject
paths are pinned without a network.
"""
from __future__ import annotations

import sys
import types

import pytest

import copilot_channels as ch

ALERT = {"severity": "high", "rule_name": "SSH brute-force", "entity_field": "src",
         "entity": "10.0.0.5", "count": 120, "recommendation": "block <src>"}


def test_slack_block_kit_shape():
    p = ch.render_alert("slack", ALERT, base_url="https://splunk/app")
    kinds = [b["type"] for b in p["blocks"]]
    assert kinds == ["header", "context", "section", "actions"]
    assert p["blocks"][0]["text"]["text"].startswith("实时告警")
    assert ":large_orange_circle:" in p["blocks"][1]["elements"][0]["text"]
    assert p["blocks"][3]["elements"][0]["url"] == "https://splunk/app/#/triage"
    # mrkdwn escaping in fields + fallback text
    assert "block &lt;src&gt;" in p["text"]
    assert any("block &lt;src&gt;" in f["text"] for f in p["blocks"][2]["fields"])


def test_teams_adaptive_card_shape():
    p = ch.render_alert("teams", ALERT, base_url="https://splunk/app")
    att = p["attachments"][0]
    assert p["type"] == "message" and att["contentType"] == "application/vnd.microsoft.card.adaptive"
    card = att["content"]
    assert card["type"] == "AdaptiveCard" and card["version"] == "1.4"
    facts = {f["title"]: f["value"] for f in card["body"][2]["facts"]}
    assert facts["严重度"] == "HIGH" and facts["主体"] == "src = 10.0.0.5"
    assert card["body"][1]["color"] == "Attention"
    assert card["actions"][0] == {"type": "Action.OpenUrl", "title": "在 Copilot 中打开", "url": "https://splunk/app/#/triage"}


def test_teams_workflows_host_allowed_connector_kept_others_rejected():
    ch.validate_target({"channel": "teams", "webhook_url": "https://prod-05.eastus.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?sig=x"})
    ch.validate_target({"channel": "teams", "webhook_url": "https://contoso.webhook.office.com/webhookb2/x"})
    with pytest.raises(ValueError):
        ch.validate_target({"channel": "teams", "webhook_url": "https://logic.azure.com.evil.com/x"})
    with pytest.raises(ValueError):
        ch.validate_target({"channel": "slack", "webhook_url": "https://hooks.slack.com.evil.com/x"})


class _Resp:
    def __init__(self, status, text=""):
        self.status_code, self.text = status, text

    def json(self):
        import json
        return json.loads(self.text)


def _fake_requests(monkeypatch, resp, seen):
    m = types.ModuleType("requests")

    class RequestException(Exception):
        pass

    def post(url, **kw):
        seen.append((url, kw))
        return resp

    m.RequestException, m.post = RequestException, post
    monkeypatch.setitem(sys.modules, "requests", m)


@pytest.mark.parametrize("channel,url,resp", [
    ("slack", "https://hooks.slack.com/services/T/B/x", _Resp(200, "ok")),
    ("teams", "https://prod-05.eastus.logic.azure.com/workflows/x", _Resp(202, "")),   # Workflows
    ("teams", "https://contoso.webhook.office.com/webhookb2/x", _Resp(200, "1")),      # legacy connector
])
def test_send_accepts_each_success_body(monkeypatch, channel, url, resp):
    seen = []
    _fake_requests(monkeypatch, resp, seen)
    body = ch.render_alert(channel, ALERT)
    ch.send({"channel": channel, "webhook_url": url}, body)
    assert seen[0][0] == url and seen[0][1]["json"] is body
    assert seen[0][1]["allow_redirects"] is False


def test_slack_app_error_is_not_retryable(monkeypatch):
    _fake_requests(monkeypatch, _Resp(200, "invalid_payload"), [])
    with pytest.raises(ch.ChannelError) as ei:
        ch.send({"channel": "slack", "webhook_url": "https://hooks.slack.com/services/T/B/x"}, {"text": "x"})
    assert ei.value.retryable is False and "invalid_payload" in str(ei.value)


def test_teams_5xx_retryable_4xx_not(monkeypatch):
    _fake_requests(monkeypatch, _Resp(503, "busy"), [])
    with pytest.raises(ch.ChannelError) as ei:
        ch.send({"channel": "teams", "webhook_url": "https://x.logic.azure.com/w"}, {"type": "message"})
    assert ei.value.retryable is True
    _fake_requests(monkeypatch, _Resp(400, "bad card"), [])
    with pytest.raises(ch.ChannelError) as ei:
        ch.send({"channel": "teams", "webhook_url": "https://x.logic.azure.com/w"}, {"type": "message"})
    assert ei.value.retryable is False


def test_teams_power_platform_workflows_url_allowed():
    # Power Automate moved Workflows trigger URLs here (logic.azure.com retired 2025-11-30)
    ch.validate_target({"channel": "teams", "webhook_url":
                        "https://default0a1b2c.d1.environment.api.powerplatform.com:443/powerautomate/automations"
                        "/direct/workflows/abc/triggers/manual/paths/invoke?api-version=1&sp=x&sv=1.0&sig=s"})
    with pytest.raises(ValueError):
        ch.validate_target({"channel": "teams", "webhook_url": "https://api.powerplatform.com.evil.com/x"})


def test_request_failure_does_not_leak_webhook_secret(monkeypatch):
    m = types.ModuleType("requests")

    class RequestException(Exception):
        pass

    def post(url, **kw):
        raise RequestException(f"HTTPSConnectionPool(host='hooks.slack.com', port=443): Max retries exceeded "
                               f"with url: {url[len('https://hooks.slack.com'):]} (Caused by timeout)")

    m.RequestException, m.post = RequestException, post
    monkeypatch.setitem(sys.modules, "requests", m)
    with pytest.raises(ch.ChannelError) as ei:
        ch.send({"channel": "slack", "webhook_url": "https://hooks.slack.com/services/T0/B0/SEKRET"}, {"text": "x"})
    assert "SEKRET" not in str(ei.value) and "SEKRET" not in repr(ei.value.params)
    assert ei.value.retryable is True


def test_slack_field_text_stays_within_block_kit_limit():
    sp = ch.render_alert("slack", {**ALERT, "recommendation": "y" * 5000})
    fields = next(b for b in sp["blocks"] if b["type"] == "section")["fields"]
    assert max(len(f["text"]) for f in fields) <= 2000


def test_scrub_drops_userinfo_and_path():
    import copilot_feishu
    out = copilot_feishu.scrub("Failed to parse: https://bot:SEKRET@h.example:8443/hook?k=SEKRET2")
    assert out == "Failed to parse: https://h.example:8443…"


@pytest.mark.parametrize("pad", range(1990, 2000))
def test_slack_field_cut_never_halves_an_entity(pad):
    # "*建议*\n" is 5 chars; the & lands at every offset around the 2000 cut
    sp = ch.render_alert("slack", {**ALERT, "recommendation": "y" * (pad - 5) + "&" * 10})
    text = next(b for b in sp["blocks"] if b["type"] == "section")["fields"][-1]["text"]
    assert len(text) <= 2000 and text.endswith(("y", "&amp;"))


@pytest.mark.parametrize("security", ["ssl", "starttls"])
def test_smtp_checks_the_server_certificate(monkeypatch, security):
    import smtplib
    import ssl
    used = []

    class _SMTP:
        def __init__(self, *a, context=None, **k):
            used.append(context)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, context=None):
            used.append(context)

        def login(self, *a):
            pass

        def send_message(self, *a, **k):
            pass

    monkeypatch.setenv("SSL_CERT_FILE", "/opt/splunk/nowhere.pem")  # as splunkd does
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    monkeypatch.setattr(smtplib, "SMTP", _SMTP)
    monkeypatch.setattr(smtplib, "SMTP_SSL", _SMTP)
    ch.send({"channel": "email", "smtp_host": "mail.example.com", "smtp_security": security,
             "email_from": "a@example.com", "email_to": "b@example.com"}, {"subject": "s", "text": "t"}, secret="p")
    assert used[-1].verify_mode == ssl.CERT_REQUIRED and used[-1].check_hostname
    assert used[-1].cert_store_stats()["x509_ca"] > 50
