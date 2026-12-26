# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Multi-channel notification dispatcher — Feishu / DingTalk / WeCom / Slack /
Teams / generic webhook / email, behind one interface the outbox
(copilot_notify) can call.

The outbox skeleton (config KV, delivery outbox, single-holder lease, exp-backoff
retry, dead-lettering) is channel-agnostic; only three things vary per channel:
  - validate_target(t)     : is the endpoint well-formed / allowed? (SSRF guard)
  - render_report/alert(..) : the channel-native payload
  - send(fields, body, ..) : how the bytes actually leave

Feishu is NOT re-implemented here — it delegates to the existing copilot_feishu
module (signing, card shape, whitelist). The pure helpers (validation, rendering,
line assembly) carry no Splunk import, so `python copilot_channels.py` self-checks
offline. Network `send` uses stdlib (requests for webhooks, smtplib for email);
zero new dependencies (AppInspect Cloud).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import re
import socket
import time
from urllib.parse import quote, urlparse

import copilot_feishu as feishu
from copilot_coded import CodedError, CodedValueError

DEFAULT_CHANNEL = "feishu"
# Order = the UI's channel picker (Elastic 版 parity: 飞书 / 钉钉 / 企业微信 / Teams /
# Slack / 邮件). "webhook" is the Splunk-side extra (generic JSON POST).
CHANNELS = ("feishu", "dingtalk", "wecom", "teams", "slack", "email", "webhook")

# Per-channel host allow-lists for the fixed SaaS endpoints. Generic "webhook"
# has no fixed host, so it goes through the SSRF guard instead (see _guard_url).
_SLACK_HOSTS = ("hooks.slack.com",)
_DINGTALK_HOSTS = ("oapi.dingtalk.com",)
_WECOM_HOSTS = ("qyapi.weixin.qq.com",)
# Teams: the retired O365 connector (`*.webhook.office.com`, answers "1") and its
# replacement, Workflows "Post to a channel when a webhook request is received"
# (answers 202 with an empty body). Workflows trigger URLs moved from
# `*.logic.azure.com` (retired 2025-11-30 for Power Automate; still used by
# Azure Logic Apps) to `*.environment.api.powerplatform.com`. All take the same
# Adaptive Card envelope.
_TEAMS_SUFFIXES = (".webhook.office.com", ".office.com", ".office365.com", ".logic.azure.com",
                   ".environment.api.powerplatform.com")
_TEAMS_HOSTS = ("outlook.office.com",)

# (no severity ladder here — it was an unused copy of copilot_severity's.)
_TEAMS_COLOR ={"critical": "D7263D", "high": "F46036", "medium": "E8B004",
                "low": "2E933C", "info": "5C6B73"}
# Adaptive Card 1.4 has no free colour; TextBlock.color is one of these names.
_ADAPTIVE_COLOR = {"critical": "Attention", "high": "Attention", "medium": "Warning",
                   "low": "Good", "info": "Accent"}
_SLACK_DOT = {"critical": ":red_circle:", "high": ":large_orange_circle:",
              "medium": ":large_yellow_circle:", "low": ":large_green_circle:", "info": ":white_circle:"}
_HTTP_TIMEOUT = 8.0
_SMTP_TIMEOUT = 15.0


class ChannelError(CodedError, RuntimeError):
    """Raised by send(). `retryable` tells the outbox to back off vs dead-letter.
    Carries an error code (copilot_coded.MESSAGES) so the UI can translate it;
    str() is still the Chinese text the outbox records."""

    def __init__(self, code, *, retryable, **params):
        super().__init__(code, **params)
        self.retryable = retryable


# --- channel selection -------------------------------------------------------

def normalize_channel(target) -> str:
    ch = (target.get("channel") or DEFAULT_CHANNEL).strip().lower()
    if ch not in CHANNELS:
        raise CodedValueError("channel_unknown", channel=ch, choices=", ".join(CHANNELS))
    return ch


# --- SSRF guard (generic webhook only) ---------------------------------------

_BLOCK_HOSTNAMES = ("localhost", "metadata.google.internal")


def _guard_url(url: str) -> None:
    """https + block obvious SSRF targets (loopback / private / link-local IPs,
    localhost, cloud metadata). The endpoint is operator-supplied but still
    crosses a trust boundary — a generic webhook has no fixed host to allow-list,
    so we reject the dangerous ones instead."""
    if not url or not isinstance(url, str):
        raise CodedValueError("webhook_url_required")
    p = urlparse(url.strip())
    if p.scheme != "https":
        raise CodedValueError("webhook_url_https")
    host = (p.hostname or "").lower()
    if not host:
        raise CodedValueError("webhook_url_no_host")
    if host in _BLOCK_HOSTNAMES or host.endswith(".local"):
        raise CodedValueError("webhook_url_blocked_host", host=host)
    ip = None
    try:
        ip = ipaddress.ip_address(host)  # host is a literal IP
    except ValueError:
        pass
    if ip is not None and _is_internal(ip):
        raise CodedValueError("webhook_url_private", host=host)


_NAT64_WKP = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")


def _is_internal(ip) -> bool:
    if ip.version == 6:
        if ip.teredo or ip in _NAT64_LOCAL:  # tunnels / site-local translators: never a webhook
            return True
        if ip in _NAT64_WKP:  # 64:ff9b::a00:1 reaches 10.0.0.1 via the NAT64 gateway
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        elif ip.sixtofour:  # 2002:0a00:0001:: wraps 10.0.0.1
            ip = ip.sixtofour
    if getattr(ip, "ipv4_mapped", None):  # ::ffff:10.0.0.1 is 10.0.0.1
        ip = ip.ipv4_mapped
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
            or ip.is_multicast or ip.is_unspecified or not ip.is_global)  # + CGNAT 100.64/10


def _resolve_public(host: str, port: int) -> str:
    """Resolve a webhook hostname at send time; refuse if ANY address is
    internal (a split-horizon / multi-A answer must not sneak one in). Returns
    the address to connect to, so the caller pins the connection to exactly
    what was checked (no second lookup for a DNS-rebinding server to answer)."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as e:
        raise ChannelError("channel_request_failed", retryable=True, channel="webhook", reason=feishu.scrub(e)) from e
    addrs = [info[4][0] for info in infos]
    for a in addrs:
        if _is_internal(ipaddress.ip_address(a.split("%", 1)[0])):
            raise ChannelError("webhook_url_private", retryable=False, host=f"{host} -> {a}")
    if not addrs:
        raise ChannelError("channel_request_failed", retryable=True, channel="webhook", reason="no address")
    return addrs[0]


def _pinned_session(hostname: str):
    """requests Session whose HTTPS connections go to the IP in the URL but do
    SNI + certificate checks against `hostname` (server_hostname /
    assert_hostname are urllib3 pool kwargs in both 1.26 and 2.x)."""
    import requests
    from requests.adapters import HTTPAdapter

    class _Pinned(HTTPAdapter):
        def init_poolmanager(self, *a, **kw):
            kw.update(server_hostname=hostname, assert_hostname=hostname)
            super().init_poolmanager(*a, **kw)

        def proxy_manager_for(self, proxy, **kw):
            kw.update(server_hostname=hostname, assert_hostname=hostname)
            return super().proxy_manager_for(proxy, **kw)

    s = requests.Session()
    s.mount("https://", _Pinned())
    return s


def validate_target(target) -> None:
    """Raise ValueError unless the target's endpoint is well-formed / allowed.
    Enforced at config write AND (defence in depth) at send-time."""
    ch = normalize_channel(target)
    if ch == "feishu":
        feishu.validate_webhook_url(target.get("webhook_url", ""))
        return
    if ch == "email":
        _validate_email(target)
        return
    url = (target.get("webhook_url") or "").strip()
    if ch == "slack":
        _guard_url(url)
        host = (urlparse(url).hostname or "").lower()
        if host not in _SLACK_HOSTS:
            raise CodedValueError("slack_host_not_allowed", host=host or "(空)", allowed=", ".join(_SLACK_HOSTS))
    elif ch == "dingtalk":
        _guard_url(url)
        host = (urlparse(url).hostname or "").lower()
        if host not in _DINGTALK_HOSTS:
            raise CodedValueError("dingtalk_host_not_allowed", host=host or "(空)", allowed=", ".join(_DINGTALK_HOSTS))
    elif ch == "wecom":
        _guard_url(url)
        host = (urlparse(url).hostname or "").lower()
        if host not in _WECOM_HOSTS:
            raise CodedValueError("wecom_host_not_allowed", host=host or "(空)", allowed=", ".join(_WECOM_HOSTS))
    elif ch == "teams":
        _guard_url(url)
        host = (urlparse(url).hostname or "").lower()
        if not (host in _TEAMS_HOSTS or any(host.endswith(s) for s in _TEAMS_SUFFIXES)):
            raise CodedValueError("teams_host_not_allowed", host=host or "(空)")
    elif ch == "webhook":
        _guard_url(url)


def _split_addrs(raw) -> list:
    return [a.strip() for a in str(raw or "").replace(";", ",").split(",") if a.strip()]


def recipients_of(target) -> list:
    """Email recipients: the Elastic edition's `recipients` list, or the legacy per-target
    `email_to` CSV string (targets saved before SMTP went global)."""
    r = target.get("recipients")
    if isinstance(r, list):
        return [str(a).strip() for a in r if str(a).strip()]
    return _split_addrs(r if r else target.get("email_to"))


def _validate_email(target) -> None:
    """Config-time check: an email target is just its recipient list. The SMTP
    server is global (see validate_smtp) and checked again at send time."""
    tos = recipients_of(target)
    if not tos:
        raise CodedValueError("recipients_required")
    for a in tos:
        if "@" not in str(a):
            raise CodedValueError("email_invalid", address=a)


_SMTP_SECURITY = ("starttls", "ssl", "none")


def validate_smtp(smtp) -> None:
    """Global SMTP block (copilot_notify config `smtp`). Raises ValueError."""
    if not (smtp.get("host") or "").strip():
        raise CodedValueError("smtp_host_required")
    if not (smtp.get("from_addr") or "").strip() or "@" not in str(smtp.get("from_addr")):
        raise CodedValueError("smtp_sender_invalid")
    port = smtp.get("port")
    try:
        if not 1 <= int(port) <= 65535:
            raise ValueError
    except (TypeError, ValueError):
        raise CodedValueError("smtp_port_invalid")
    sec = str(smtp.get("security") or "starttls").lower()
    if sec not in _SMTP_SECURITY:
        raise CodedValueError("smtp_security_invalid", security=sec, choices=", ".join(_SMTP_SECURITY))


# --- neutral line assembly (shared across text channels) ---------------------

# Push cards (report + alert) follow the notification language = [reports]
# language. Keys = zh text.
_EN = {
    "巡检报告": "Report", "周期": "Period", "区间": "Window", "AI 调用": "AI calls",
    "成功率": "Success rate", "告警分诊": "Alert triage", "安全巡检报告": "Security operations report",
    "告警 {a} · 聚类 {c} · 疑似误报 {fp}": "alerts {a} · clusters {c} · likely FP {fp}",
    "在 Copilot 中打开": "Open in Copilot", "在产品中查看": "View in Copilot",
    "安全告警": "Security alert", "实时告警": "Live alert", "严重度": "Severity",
    "攻击意图": "Attack intent", "主体": "Entity", "命中数": "Hits", "建议": "Recommendation",
}


_ZH = {v: k for k, v in _EN.items()}
# _ZH maps translated webhook field names back to their fixed zh keys; two zh
# labels sharing one English text would silently mis-map, so fail at import.
assert len(_ZH) == len(_EN), "copilot_channels._EN values must be unique"


def _tr(text, lang):
    return _EN.get(text, text) if lang == "en" else text


def _report_meta(report, lang="zh"):
    label = report.get("label") or report.get("period") or _tr("巡检报告", lang)
    summary = report.get("summary") or {}
    usage = summary.get("usage") or {}
    triage = summary.get("triage") or {}
    total = usage.get("total", 0)
    rate = usage.get("success_rate")
    rate_str = f"{rate:.0%}" if isinstance(rate, (int, float)) else "—"
    lines = [
        (_tr("周期", lang), str(label)),
        (_tr("区间", lang), f"{report.get('start_at', '?')} → {report.get('end_at', '?')}"),
        (_tr("AI 调用", lang), f"{total:,}"),
        (_tr("成功率", lang), rate_str),
    ]
    if triage.get("runs"):
        lines.append((_tr("告警分诊", lang), _tr("告警 {a} · 聚类 {c} · 疑似误报 {fp}", lang).format(
            a=f"{triage.get('total_alerts', 0):,}", c=triage.get("total_clusters", 0),
            fp=triage.get("likely_fp", 0))))
    if report.get("license_status"):
        lines.append(("License", str(report["license_status"])))
    return f"{_tr('安全巡检报告', lang)} · {label}", "info", lines


def _alert_meta(alert, lang="zh"):
    severity = (alert.get("severity") or "info").lower()
    title = (alert.get("rule_name") or alert.get("signature")
             or alert.get("attack_intent") or _tr("安全告警", lang))
    lines = [(_tr("严重度", lang), severity.upper())]
    if alert.get("attack_intent"):
        lines.append((_tr("攻击意图", lang), str(alert["attack_intent"])))
    ef, ev = alert.get("entity_field"), alert.get("entity")
    if ef or ev:
        lines.append((_tr("主体", lang), f"{ef or '?'} = {ev or '?'}"))
    if alert.get("count"):
        c = alert["count"]
        lines.append((_tr("命中数", lang), str(int(c) if str(c).isdigit() else c)))
    if alert.get("recommendation"):
        lines.append((_tr("建议", lang), str(alert["recommendation"])))
    return f"{_tr('实时告警', lang)} · {title}", severity, lines


def _link(base_url, frag):
    return f"{base_url.rstrip('/')}/#/{frag}" if base_url else ""


# --- per-channel rendering ---------------------------------------------------

def _slack_esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _slack_payload(title, severity, lines, link, lang="zh"):
    """Block Kit card. `text` stays as the notification-preview / fallback for
    clients that don't render blocks. Section fields are capped at 10 by Slack;
    the meta lines never exceed 6."""
    # Slack caps a field's WHOLE text at 2000 chars; past it the post is invalid_blocks.
    # Cutting after escaping can halve an entity (&am…): drop the partial one.
    fields = [{"type": "mrkdwn", "text": re.sub(r"&[a-z]{0,3}$", "", f"*{_slack_esc(k)}*\n{_slack_esc(v)}"[:2000])}
              for k, v in lines[:10]]
    blocks = [
        {"type": "header", "text": {"type": "plain_text", "text": str(title)[:150], "emoji": True}},
        {"type": "context", "elements": [{"type": "mrkdwn",
                                          "text": f"{_SLACK_DOT.get(severity, ':white_circle:')} *{severity.upper()}* · RST AI Copilot for Splunk"}]},
    ]
    if fields:
        blocks.append({"type": "section", "fields": fields})
    if link:
        blocks.append({"type": "actions", "elements": [{
            "type": "button", "text": {"type": "plain_text", "text": _tr("在 Copilot 中打开", lang), "emoji": True},
            "url": link, "style": "primary"}]})
    fallback = [f"*{_slack_esc(title)}*"] + [f"*{_slack_esc(k)}*: {_slack_esc(v)}" for k, v in lines]
    if link:
        fallback.append(f"<{link}|{_tr('在 Copilot 中打开', lang)}>")
    return {"text": "\n".join(fallback), "blocks": blocks}


def _teams_payload(title, severity, lines, link, lang="zh"):
    """Adaptive Card 1.4 in the message envelope both the O365 connector and
    Workflows accept. The MessageCard format is deprecated (connectors retired
    2025); FactSet carries the meta lines, Action.OpenUrl the deep link."""
    card = {
        "type": "AdaptiveCard", "version": "1.4",
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "msteams": {"width": "Full"},
        "body": [
            {"type": "TextBlock", "text": str(title), "weight": "Bolder", "size": "Medium", "wrap": True},
            {"type": "TextBlock", "text": f"{severity.upper()} · RST AI Copilot for Splunk", "isSubtle": True,
             "spacing": "None", "color": _ADAPTIVE_COLOR.get(severity, "Accent")},
            {"type": "FactSet", "facts": [{"title": str(k), "value": str(v)} for k, v in lines]},
        ],
    }
    if link:
        card["actions"] = [{"type": "Action.OpenUrl", "title": _tr("在 Copilot 中打开", lang), "url": link}]
    return {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]}


def _md_lines(title, lines, link, lang="zh"):
    sep = ": " if lang == "en" else "："
    body = [f"### {title}"] + [f"- **{k}**{sep}{v}" for k, v in lines]
    if link:
        body.append(f"[{_tr('在产品中查看', lang)}]({link})")
    return "\n".join(body)


def _dingtalk_payload(title, severity, lines, link, lang="zh"):
    return {"msgtype": "markdown", "markdown": {"title": title, "text": _md_lines(title, lines, link, lang)}}


def _wecom_payload(title, severity, lines, link, lang="zh"):
    return {"msgtype": "markdown", "markdown": {"content": _md_lines(title, lines, link, lang)}}


def _webhook_payload(kind, title, severity, lines, link):
    return {
        "source": "rst_splunk_ai_copilot", "type": kind, "title": title,
        # field NAMES are a machine contract: always the zh keys, whatever the language
        "severity": severity, "fields": {_ZH.get(str(k), str(k)): str(v) for k, v in lines},
        "url": link or None,
    }


def _email_payload(title, severity, lines, link):
    text = [title, ""]
    text += [f"{k}: {v}" for k, v in lines]
    if link:
        text += ["", link]
    return {"subject": f"[RST Copilot] {title}", "text": "\n".join(text)}


def render_report(channel, report, base_url="", lang="zh"):
    if channel == "feishu":
        return feishu.render_report_card(report, base_url=base_url, lang=lang)
    title, severity, lines = _report_meta(report, lang)
    link = _link(base_url, "reports")
    if channel == "dingtalk":
        return _dingtalk_payload(title, severity, lines, link, lang)
    if channel == "wecom":
        return _wecom_payload(title, severity, lines, link, lang)
    if channel == "slack":
        return _slack_payload(title, severity, lines, link, lang)
    if channel == "teams":
        return _teams_payload(title, severity, lines, link, lang)
    if channel == "email":
        return _email_payload(title, severity, lines, link)
    return _webhook_payload("report", title, severity, lines, link)


def render_alert(channel, alert, base_url="", lang="zh"):
    if channel == "feishu":
        return feishu.render_alert_card(alert, base_url=base_url, lang=lang)
    title, severity, lines = _alert_meta(alert, lang)
    link = _link(base_url, "triage")
    if channel == "dingtalk":
        return _dingtalk_payload(title, severity, lines, link, lang)
    if channel == "wecom":
        return _wecom_payload(title, severity, lines, link, lang)
    if channel == "slack":
        return _slack_payload(title, severity, lines, link, lang)
    if channel == "teams":
        return _teams_payload(title, severity, lines, link, lang)
    if channel == "email":
        return _email_payload(title, severity, lines, link)
    return _webhook_payload("alert", title, severity, lines, link)


# --- send fields (denormalized into the delivery doc) ------------------------

_EMAIL_FIELDS = ("smtp_host", "smtp_port", "smtp_tls", "email_from", "email_to")


def send_fields(target, smtp=None) -> dict:
    """The non-secret target fields send() needs, denormalized into the outbox
    delivery doc so the worker can send without re-reading config. Email merges
    the GLOBAL smtp block (host/port/security/username/from) with the target's
    recipients; a legacy target that still carries its own smtp_* keeps them."""
    ch = normalize_channel(target)
    out = {"channel": ch}
    if ch == "email":
        smtp = smtp or {}
        out["email_to"] = ", ".join(recipients_of(target))
        out["smtp_host"] = smtp.get("host") or target.get("smtp_host")
        out["smtp_port"] = smtp.get("port") or target.get("smtp_port")
        out["smtp_security"] = smtp.get("security") or ("starttls" if _smtp_use_tls(target) else "none")
        out["smtp_username"] = smtp.get("username") or ""
        out["email_from"] = smtp.get("from_addr") or target.get("email_from")
        out["email_from_name"] = smtp.get("from_name") or ""
    else:
        out["webhook_url"] = target.get("webhook_url")
    return out


# --- send --------------------------------------------------------------------

def send(fields, body, *, secret=None, verify_tls=True):
    """Deliver `body` via the channel named in fields['channel']. Raises
    ChannelError(retryable=...) on failure; never raises anything else."""
    ch = (fields.get("channel") or DEFAULT_CHANNEL).lower()
    if ch == "feishu":
        try:
            feishu.send(fields.get("webhook_url"), body, secret=secret, verify_tls=verify_tls)
        except feishu.FeishuError as e:
            raise ChannelError(e.code, retryable=e.retryable, **e.params) from e
        return
    if ch == "email":
        _send_email(fields, body, secret=secret)
        return
    _send_webhook(ch, fields.get("webhook_url"), body, verify_tls=verify_tls, secret=secret)


def dingtalk_sign(secret: str, timestamp_ms: str) -> str:
    """DingTalk robot signature: HMAC-SHA256(key=secret, msg="{ts}\\n{secret}"),
    base64 then URL-encoded; ts is MILLISECONDS. (Feishu is the mirror image —
    string_to_sign as key, empty message — so the two must not share code.)"""
    digest = hmac.new(secret.encode("utf-8"), f"{timestamp_ms}\n{secret}".encode("utf-8"),
                      hashlib.sha256).digest()
    return quote(base64.b64encode(digest).decode("ascii"), safe="")


def _send_webhook(channel, url, body, *, verify_tls=True, secret=None):
    import requests
    validate_target({"channel": channel, "webhook_url": url})  # boundary re-check
    if channel == "dingtalk" and secret:
        ts = str(int(time.time() * 1000))
        url = f"{url}{'&' if '?' in url else '?'}timestamp={ts}&sign={dingtalk_sign(secret, ts)}"
    headers = {"Content-Type": "application/json"}
    post = requests.post
    if channel == "webhook":
        # Generic webhook has no host allow-list: resolve now, refuse internal
        # addresses, and connect to the checked IP (DNS rebinding can't swap it).
        p = urlparse(url)
        try:
            ipaddress.ip_address(p.hostname)  # literal IP: _guard_url already vetted it
        except ValueError:
            ip = _resolve_public(p.hostname, p.port or 443)
            userinfo = p.netloc.rpartition("@")[0]
            host = f"[{ip}]" if ":" in ip else ip
            netloc = (f"{userinfo}@" if userinfo else "") + host + (f":{p.port}" if p.port else "")
            headers["Host"] = p.hostname + (f":{p.port}" if p.port else "")
            url = p._replace(netloc=netloc).geturl()
            post = _pinned_session(p.hostname).post
    try:
        # allow_redirects=False: _guard_url / the per-channel host allow-list vet
        # the URL we send, not wherever a 3xx points. Following one would carry the
        # notification body (and any bearer-ish header) past the SSRF guard.
        resp = post(url, json=body, headers=headers,
                    timeout=_HTTP_TIMEOUT, verify=verify_tls,
                    allow_redirects=False)
    except requests.RequestException as e:
        raise ChannelError("channel_request_failed", retryable=True, channel=channel, reason=feishu.scrub(e)) from e
    if resp.status_code >= 500:
        raise ChannelError("channel_http_error", retryable=True, channel=channel, status=resp.status_code)
    if resp.status_code >= 400:
        raise ChannelError("channel_http_rejected", retryable=resp.status_code == 429,
                           channel=channel, status=resp.status_code, body=resp.text[:200])
    # With redirects disabled a 3xx is NOT a delivery — without this it would fall
    # through as success and the outbox would mark an undelivered alert "sent".
    if 300 <= resp.status_code < 400:
        raise ChannelError("channel_redirect", retryable=False, channel=channel, status=resp.status_code)
    # Slack returns literal "ok"; Teams returns "1". A non-ok 2xx body from Slack
    # signals an application error (e.g. invalid_payload) — surface it.
    if channel == "slack" and resp.text.strip() and resp.text.strip().lower() != "ok":
        raise ChannelError("slack_rejected", retryable=False, body=resp.text[:200])
    # DingTalk / WeCom answer 200 even on failure; the verdict is errcode.
    if channel in ("dingtalk", "wecom"):
        try:
            data = resp.json() if resp.text.strip() else {}
        except ValueError:
            raise ChannelError("channel_bad_json", retryable=False, channel=channel, body=resp.text[:200])
        code = data.get("errcode", 0)
        if code not in (0, "0", None):
            # 130101 (dingtalk) / 45009 (wecom) = rate limited -> retry later
            raise ChannelError("channel_errcode", retryable=code in (130101, 45009),
                               channel=channel, errcode=code, errmsg=data.get("errmsg", ""))


def _smtp_use_tls(fields) -> bool:
    """Secure default: TLS on unless explicitly disabled. A stored None (key
    present, value null) must NOT read as off — str(None)='none' would silently
    skip starttls and send the SMTP password in cleartext."""
    tls_raw = fields.get("smtp_tls")
    return tls_raw is None or str(tls_raw).strip().lower() not in ("0", "false", "no", "off")


# Where Linux keeps its CA certificates, an internal CA the admin added included.
_OS_CA_BUNDLES = ("/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/ca-bundle.pem")


def _tls_context():
    """Certificate and host name checked (smtplib's own default checks neither).
    splunkd points SSL_CERT_FILE at a Splunk-internal path, so Python's default
    store may be empty: add certifi's public CAs and the operating system's."""
    import ssl
    ctx = ssl.create_default_context()
    bundles = list(_OS_CA_BUNDLES)
    try:
        import certifi
        bundles.append(certifi.where())
    except ImportError:
        pass
    for path in bundles:
        try:
            ctx.load_verify_locations(cafile=path)
        except (OSError, ssl.SSLError):  # not on this system / unreadable
            pass
    return ctx


def _send_email(fields, body, *, secret=None):
    import smtplib
    from email.message import EmailMessage
    from email.utils import formataddr
    validate_target({**fields, "channel": "email"})  # boundary re-check (recipients)
    if not (fields.get("smtp_host") or "").strip() or not (fields.get("email_from") or "").strip():
        raise ChannelError("smtp_not_configured", retryable=False)
    msg = EmailMessage()
    msg["Subject"] = body.get("subject", "RST Copilot 通知")
    from_addr = fields.get("email_from")
    msg["From"] = formataddr((fields.get("email_from_name"), from_addr)) if fields.get("email_from_name") else from_addr
    tos = _split_addrs(fields.get("email_to"))
    msg["To"] = ", ".join(tos)
    msg.set_content(body.get("text", ""))
    host = fields.get("smtp_host")
    security = str(fields.get("smtp_security") or ("starttls" if _smtp_use_tls(fields) else "none")).lower()
    port = int(fields.get("smtp_port") or (465 if security == "ssl" else 587))
    login_user = fields.get("smtp_username") or from_addr
    try:
        tls = _tls_context()
        with (smtplib.SMTP_SSL(host, port, timeout=_SMTP_TIMEOUT, context=tls) if security == "ssl"
              else smtplib.SMTP(host, port, timeout=_SMTP_TIMEOUT)) as s:
            if security == "starttls":
                s.starttls(context=tls)
            if secret and login_user:
                s.login(login_user, secret)
            s.send_message(msg, from_addr=from_addr, to_addrs=tos)
    except smtplib.SMTPResponseException as e:
        # 4xx = transient (retry), 5xx = permanent (dead-letter).
        raise ChannelError("smtp_error", retryable=400 <= (e.smtp_code or 0) < 500,
                           smtp_code=e.smtp_code, smtp_error=repr(e.smtp_error)) from e
    except (smtplib.SMTPException, OSError) as e:
        raise ChannelError("email_send_failed", retryable=True, reason=feishu.scrub(e)) from e


def demo():
    # channel normalization + membership
    assert normalize_channel({}) == "feishu"
    assert normalize_channel({"channel": "SLACK"}) == "slack"
    try:
        normalize_channel({"channel": "sms"}); assert False
    except ValueError:
        pass

    # SSRF guard: reject private/loopback/metadata, accept a public https host
    _guard_url("https://example.com/hook")
    for bad in ("http://example.com/x", "https://127.0.0.1/x", "https://10.0.0.5/x",
                "https://localhost/x", "https://169.254.169.254/x",
                "https://metadata.google.internal/x", "https://foo.local/x"):
        try:
            _guard_url(bad); assert False, bad
        except ValueError:
            pass

    # per-channel target validation
    validate_target({"channel": "slack", "webhook_url": "https://hooks.slack.com/services/T/B/x"})
    validate_target({"channel": "teams", "webhook_url": "https://acme.webhook.office.com/webhookb2/x"})
    for bad in ({"channel": "slack", "webhook_url": "https://evil.com/x"},
                {"channel": "teams", "webhook_url": "https://evil.com/x"}):
        try:
            validate_target(bad); assert False
        except ValueError:
            pass

    # dingtalk / wecom host allow-lists
    validate_target({"channel": "dingtalk", "webhook_url": "https://oapi.dingtalk.com/robot/send?access_token=x"})
    validate_target({"channel": "wecom", "webhook_url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=x"})
    for bad in ({"channel": "dingtalk", "webhook_url": "https://evil.com/x"},
                {"channel": "wecom", "webhook_url": "https://evil.com/x"}):
        try:
            validate_target(bad); assert False
        except ValueError:
            pass
    # dingtalk signature: deterministic, key=secret, msg="ts\nsecret", url-encoded
    assert dingtalk_sign("s", "1") == quote(base64.b64encode(
        hmac.new(b"s", b"1\ns", hashlib.sha256).digest()).decode(), safe="")

    # email validation: recipients (the Elastic edition shape) or legacy email_to CSV
    validate_target({"channel": "email", "recipients": ["b@x.com", "c@x.com"]})
    validate_target({"channel": "email", "email_to": "b@x.com, c@x.com"})
    for bad in ({"channel": "email", "recipients": []},
                {"channel": "email", "email_to": "nope"}):
        try:
            validate_target(bad); assert False
        except ValueError:
            pass
    validate_smtp({"host": "smtp.x.com", "port": 587, "security": "starttls", "from_addr": "a@x.com"})
    for bad in ({"host": "", "port": 587, "from_addr": "a@x.com"},
                {"host": "s", "port": 70000, "from_addr": "a@x.com"},
                {"host": "s", "port": 25, "from_addr": "nope"},
                {"host": "s", "port": 25, "from_addr": "a@x.com", "security": "tls13"}):
        try:
            validate_smtp(bad); assert False
        except ValueError:
            pass

    # SMTP TLS secure default: None/missing/unknown -> on; only explicit off -> off
    assert _smtp_use_tls({"smtp_tls": None}) is True   # the bug: stored null must not disable TLS
    assert _smtp_use_tls({}) is True
    assert _smtp_use_tls({"smtp_tls": "1"}) is True
    assert _smtp_use_tls({"smtp_tls": "0"}) is False
    assert _smtp_use_tls({"smtp_tls": "false"}) is False

    # rendering shapes
    report = {"label": "过去 24 小时", "start_at": "s", "end_at": "e",
              "summary": {"usage": {"total": 12, "success_rate": 0.9},
                          "triage": {"runs": 1, "total_alerts": 5, "total_clusters": 2, "likely_fp": 1}}}
    alert = {"severity": "high", "attack_intent": "brute<force>", "entity_field": "src_ip",
             "entity": "1.2.3.4", "count": "40", "recommendation": "封禁"}
    sp = render_alert("slack", alert, base_url="https://x/app")
    assert "*实时告警" in sp["text"] and "brute&lt;force&gt;" in sp["text"]  # escaped fallback
    assert sp["blocks"][0]["type"] == "header" and sp["blocks"][1]["type"] == "context"
    assert any(b["type"] == "section" and len(b["fields"]) == 5 for b in sp["blocks"])
    assert sp["blocks"][-1]["elements"][0]["url"].endswith("/#/triage")
    assert "blocks" in render_alert("slack", alert) and render_alert("slack", alert)["blocks"][-1]["type"] != "actions"
    tp = render_report("teams", report, base_url="https://x/app")
    assert tp["type"] == "message" and tp["attachments"][0]["contentType"].endswith("card.adaptive")
    card = tp["attachments"][0]["content"]
    assert card["version"] == "1.4" and card["body"][2]["type"] == "FactSet" and card["body"][2]["facts"]
    assert card["actions"][0]["url"].endswith("/#/reports")
    assert "actions" not in render_alert("teams", alert)["attachments"][0]["content"]
    validate_target({"channel": "teams", "webhook_url": "https://prod-12.westus.logic.azure.com:443/workflows/x/triggers/manual/paths/invoke?sig=y"})
    validate_target({"channel": "teams", "webhook_url": "https://default0a1b.d1.environment.api.powerplatform.com:443"
                     "/powerautomate/automations/direct/workflows/x/triggers/manual/paths/invoke?api-version=1&sig=y"})
    dp = render_alert("dingtalk", alert)
    assert dp["msgtype"] == "markdown" and dp["markdown"]["title"].startswith("实时告警")
    assert render_report("wecom", report)["markdown"]["content"].startswith("### 安全巡检报告")
    wp = render_alert("webhook", alert)
    assert wp["type"] == "alert" and wp["fields"]["严重度"] == "HIGH"
    ep = render_alert("email", alert)
    assert ep["subject"].startswith("[RST Copilot]") and "src_ip = 1.2.3.4" in ep["text"]
    # feishu still delegates unchanged
    fc = render_alert("feishu", alert)
    assert fc["msg_type"] == "interactive"

    # send_fields denormalization
    assert send_fields({"channel": "slack", "webhook_url": "u"}) == {"channel": "slack", "webhook_url": "u"}
    ef = send_fields({"channel": "email", "smtp_host": "s", "email_to": "b@x", "email_from": "a@x"})
    assert ef["channel"] == "email" and ef["smtp_host"] == "s" and ef["email_to"] == "b@x"  # legacy per-target
    gf = send_fields({"channel": "email", "recipients": ["b@x", "c@x"]},
                     smtp={"host": "g", "port": 465, "security": "ssl", "from_addr": "f@x", "username": "u"})
    assert gf["smtp_host"] == "g" and gf["smtp_security"] == "ssl" and gf["email_to"] == "b@x, c@x" and gf["smtp_username"] == "u"

    # send routes ChannelError from a channel to the caller (fake requests)
    import sys, types
    fake_req = types.ModuleType("requests")
    class _RE(Exception):
        pass
    fake_req.RequestException = _RE
    def _post(url, **kw):
        raise _RE("boom")
    fake_req.post = _post
    sys.modules["requests"] = fake_req
    try:
        send({"channel": "slack", "webhook_url": "https://hooks.slack.com/services/x"}, {"text": "hi"})
        assert False
    except ChannelError as e:
        assert e.retryable is True
    finally:
        del sys.modules["requests"]

    print("copilot_channels self-check OK")


if __name__ == "__main__":
    demo()
