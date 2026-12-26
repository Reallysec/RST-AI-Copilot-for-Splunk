# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Feishu (Lark) custom-bot webhook provider — Splunk port.

Pure helpers (sign / render_report_card / render_alert_card / validate_webhook_url
/ _esc) + one sync `send` (requests, not async httpx). Provider-agnostic at the
outbox layer so Slack/DingTalk can slot in later; Feishu is the only impl today.

Feishu custom bot:
  - card: {"msg_type":"interactive","card": {...}}
  - signature (when the bot enables 签名校验):
        string_to_sign = f"{timestamp}\\n{secret}"
        sign = base64(HMAC_SHA256(key=string_to_sign, msg=b""))
    {"timestamp": ts, "sign": sign} merged into the POST body.
  - success is code==0 in the JSON body (HTTP is often 200 even on error).

Pure functions carry no Splunk import, so `python copilot_feishu.py` self-checks
offline (sign vector, URL whitelist, card shape, markdown escaping).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import time
from urllib.parse import urlparse

from copilot_severity import SEVERITY_DESC as _SEVERITY_DESC
from copilot_coded import CodedError, CodedValueError

# SSRF guard: only these hosts may receive a webhook POST (operator-configured
# URL still crosses a trust boundary).
ALLOWED_HOSTS = ("open.feishu.cn", "open.larksuite.com")

_SEVERITY_TEMPLATE = {
    "critical": "red", "high": "orange", "medium": "yellow", "low": "green", "info": "grey",
}
_TIMEOUT_SECONDS = 8.0

# Brand footer on every card; doubles as the "RST" keyword a bot with 关键词
# security enabled requires the message to contain.
_FOOTER = {"tag": "note", "elements": [{"tag": "plain_text", "content": "RST AI Copilot for Splunk"}]}
_LARK_MD_META = "\\`*_[]()~"


# A webhook URL's path/query IS the credential (Slack / Teams / WeCom / Feishu
# keys), and requests puts it in its exception text ("... with url: /services/
# T/B/xyz"). That text lands in the delivery doc and the UI, so cut it.
# Userinfo (a generic webhook may carry user:token@) goes too.
_URL_TAIL = re.compile(r"(https?://)(?:[^/?#\s'\"@]*@)?([^/?#\s'\"]*)[^\s'\")]*|(url: )\S+")


def scrub(text) -> str:
    """Exception text with every URL's userinfo and path/query replaced by "…"."""
    return _URL_TAIL.sub(lambda m: (m.group(1) + m.group(2) if m.group(1) else m.group(3)) + "…", str(text))


class FeishuError(CodedError, RuntimeError):
    """Raised by `send`. `retryable` tells the outbox to back off vs dead-letter.
    Coded (copilot_coded.MESSAGES) so the UI can translate it."""

    def __init__(self, code, *, retryable, **params):
        super().__init__(code, **params)
        self.retryable = retryable


def validate_webhook_url(url: str) -> None:
    """Raise ValueError unless `url` is an https Feishu/Lark bot webhook. Enforced
    at config write AND send-time (defence in depth)."""
    if not url or not isinstance(url, str):
        raise CodedValueError("webhook_url_required")
    parsed = urlparse(url.strip())
    if parsed.scheme != "https":
        raise CodedValueError("webhook_url_https")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise CodedValueError("feishu_host_not_allowed", host=host or "(空)", allowed=", ".join(ALLOWED_HOSTS))
    if "/open-apis/bot/v2/hook/" not in parsed.path:
        raise CodedValueError("feishu_not_bot_url")


def sign(secret: str, timestamp: str) -> str:
    """base64(HMAC-SHA256(key=f'{ts}\\n{secret}', msg=b''))."""
    string_to_sign = f"{timestamp}\n{secret}"
    digest = hmac.new(string_to_sign.encode("utf-8"), b"", hashlib.sha256).digest()
    return base64.b64encode(digest).decode("utf-8")


def _worst_severity(counts) -> str:
    if not counts:
        return "info"
    for sev in _SEVERITY_DESC:
        if counts.get(sev):
            return sev
    return "info"


def _esc(value) -> str:
    """Escape Lark-markdown metachars in attacker-influenced values (rule names,
    subjects) so crafted content can't rewrite card layout / inject links."""
    s = str(value)
    for ch in _LARK_MD_META:
        s = s.replace(ch, "\\" + ch)
    return s


def _md(content):
    return {"tag": "div", "text": {"tag": "lark_md", "content": content}}


def _action_button(text, url):
    return {"tag": "action", "actions": [
        {"tag": "button", "text": {"tag": "plain_text", "content": text}, "type": "primary", "url": url}]}


def _card(header_title, template, elements):
    return {
        "msg_type": "interactive",
        "card": {
            "config": {"wide_screen_mode": True},
            "header": {"template": template, "title": {"tag": "plain_text", "content": header_title}},
            "elements": [*elements, _FOOTER],
        },
    }


def render_report_card(report, *, base_url="", lang="zh"):
    """Scheduled 巡检报告 -> Feishu card (summary + link, never the full markdown —
    cards cap ~30KB, the full report lives in the app). `lang` = [reports] language."""
    en = lang == "en"
    label = report.get("label") or report.get("period") or ("Report" if en else "巡检报告")
    summary = report.get("summary") or {}
    usage = summary.get("usage") or {}
    triage = summary.get("triage") or {}
    worst = _worst_severity({r["severity"]: r["count"] for r in (triage.get("by_severity") or [])})
    template = _SEVERITY_TEMPLATE.get(worst, "blue")

    total = usage.get("total", 0)
    rate = usage.get("success_rate")
    rate_str = f"{rate:.0%}" if isinstance(rate, (int, float)) else "—"
    window = f"{_esc(report.get('start_at', '?'))} → {_esc(report.get('end_at', '?'))}"
    a, c, fp = f"{triage.get('total_alerts', 0):,}", triage.get("total_clusters", 0), triage.get("likely_fp", 0)
    if en:
        lines = [f"**Period**: {_esc(label)}", f"**Window**: {window}",
                 f"**AI calls**: {total:,}　**Success rate**: {rate_str}"]
        if triage.get("runs"):
            lines.append(f"**Alert triage**: alerts {a} · clusters {c} · likely FP {fp}")
    else:
        lines = [f"**周期**：{_esc(label)}", f"**区间**：{window}",
                 f"**AI 调用**：{total:,}　**成功率**：{rate_str}"]
        if triage.get("runs"):
            lines.append(f"**告警分诊**：告警 {a} · 聚类 {c} · 疑似误报 {fp}")
    if report.get("license_status"):
        lines.append(f"**License**{': ' if en else '：'}{_esc(report['license_status'])}")

    elements = [_md("\n".join(lines))]
    if base_url:
        elements.append(_action_button("View full report" if en else "查看完整报告",
                                       f"{base_url.rstrip('/')}/#/reports"))
    title = "Security operations report" if en else "安全巡检报告"
    return _card(f"{title} · {label}", template, elements)


_ALERT_EN = {"安全告警": "Security alert", "严重度": "Severity", "攻击意图": "Attack intent",
             "主体": "Entity", "命中数": "Hits", "建议": "Recommendation",
             "在产品中查看": "View in Copilot", "实时告警": "Live alert"}


def render_alert_card(alert, *, base_url="", lang="zh"):
    """One alert / triage cluster -> Feishu card. `lang` = [reports] language."""
    en = lang == "en"

    def t(zh):
        return _ALERT_EN[zh] if en else zh

    sep = ": " if en else "："
    severity = (alert.get("severity") or "info").lower()
    template = _SEVERITY_TEMPLATE.get(severity, "blue")
    title = alert.get("rule_name") or alert.get("signature") or alert.get("attack_intent") or t("安全告警")

    lines = [f"**{t('严重度')}**{sep}{severity.upper()}"]
    if alert.get("attack_intent"):
        lines.append(f"**{t('攻击意图')}**{sep}{_esc(alert['attack_intent'])}")
    ef, ev = alert.get("entity_field"), alert.get("entity")
    if ef or ev:
        lines.append(f"**{t('主体')}**{sep}`{_esc(ef or '?')} = {_esc(ev or '?')}`")
    if alert.get("count"):
        c = alert["count"]
        lines.append(f"**{t('命中数')}**{sep}{int(c) if str(c).isdigit() else _esc(c)}")
    if alert.get("recommendation"):
        lines.append(f"**{t('建议')}**{sep}{_esc(alert['recommendation'])}")

    elements = [_md("\n".join(lines))]
    if base_url:
        elements.append(_action_button(t("在产品中查看"), f"{base_url.rstrip('/')}/#/triage"))
    return _card(f"{t('实时告警')} · {_esc(title)}", template, elements)


def send(webhook_url, body, *, secret=None, verify_tls=True, timestamp=None):
    """POST a rendered card to a Feishu bot webhook. Raises FeishuError with
    `retryable` set; never raises anything else. `timestamp` injectable for tests."""
    import requests
    validate_webhook_url(webhook_url)  # boundary re-check
    payload = dict(body)
    if secret:
        ts = timestamp or str(int(time.time()))
        payload["timestamp"] = ts
        payload["sign"] = sign(secret, ts)

    try:
        # allow_redirects=False: validate_webhook_url vets the URL we send, not
        # wherever a 3xx points — following one would carry the card body (and the
        # signed timestamp) to an unvalidated host.
        resp = requests.post(webhook_url, json=payload,
                             headers={"Content-Type": "application/json"},
                             timeout=_TIMEOUT_SECONDS, verify=verify_tls,
                             allow_redirects=False)
    except requests.RequestException as e:
        raise FeishuError("feishu_request_failed", retryable=True, reason=scrub(e)) from e

    if resp.status_code >= 500:
        raise FeishuError("feishu_http_error", retryable=True, status=resp.status_code)
    if 300 <= resp.status_code < 400:
        # Not a delivery; without this it falls through to the JSON check and a
        # non-JSON 3xx body would be recorded as "sent".
        raise FeishuError("feishu_redirect", retryable=False, status=resp.status_code)
    if resp.status_code >= 400:
        raise FeishuError("feishu_http_rejected", retryable=resp.status_code == 429,
                          status=resp.status_code, body=resp.text[:200])
    try:
        data = resp.json()
    except ValueError:
        return  # non-JSON 2xx — treat as delivered
    code = data.get("code")
    if code not in (0, None):
        raise FeishuError("feishu_errcode", retryable=code in (9499,), errcode=code, errmsg=data.get("msg"))


def demo():
    leak = ("HTTPSConnectionPool(host='hooks.slack.com', port=443): Max retries exceeded with url: "
            "/services/T0/B0/sekret (Caused by x) https://h.example/a?sig=sekret")
    assert "sekret" not in scrub(leak) and "hooks.slack.com" in scrub(leak) and "https://h.example…" in scrub(leak)
    assert scrub("Failed to parse: https://bot:sekret@h.example:8443/x") == "Failed to parse: https://h.example:8443…"
    # sign: Feishu documented behaviour — deterministic, base64, 44 chars (sha256).
    s = sign("mysecret", "1609459200")
    assert s == sign("mysecret", "1609459200") and len(s) == 44
    assert sign("a", "1") != sign("b", "1")

    # URL whitelist
    validate_webhook_url("https://open.feishu.cn/open-apis/bot/v2/hook/abc")
    for bad in ("", "http://open.feishu.cn/open-apis/bot/v2/hook/x",
                "https://evil.com/open-apis/bot/v2/hook/x",
                "https://open.feishu.cn/wrong/path"):
        try:
            validate_webhook_url(bad)
            assert False, f"should reject {bad!r}"
        except ValueError:
            pass

    # markdown escape neutralizes injection metachars
    assert _esc("a*b[c](d)") == "a\\*b\\[c\\]\\(d\\)"

    # report card: severity template from worst triage severity + footer keyword
    rc = render_report_card({
        "label": "过去 24 小时", "start_at": "s", "end_at": "e", "license_status": "active",
        "summary": {"usage": {"total": 12, "success_rate": 0.9},
                    "triage": {"runs": 1, "total_alerts": 100, "total_clusters": 3,
                               "likely_fp": 1, "by_severity": [{"severity": "high", "count": 2}]}},
    }, base_url="https://x/app")
    assert rc["msg_type"] == "interactive"
    assert rc["card"]["header"]["template"] == "orange"  # worst=high
    assert rc["card"]["elements"][-1] == _FOOTER
    assert any(e.get("tag") == "action" for e in rc["card"]["elements"])  # link button

    # alert card: escaped subject, severity colour
    ac = render_alert_card({"severity": "critical", "attack_intent": "brute_force",
                            "entity_field": "src_ip", "entity": "1.2.3.4", "count": "40",
                            "recommendation": "封禁"})
    assert ac["card"]["header"]["template"] == "red"
    body_md = ac["card"]["elements"][0]["text"]["content"]
    assert "brute\\_force" in body_md and "1.2.3.4" in body_md  # underscore escaped
    print("copilot_feishu self-check OK")


if __name__ == "__main__":
    demo()
