# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Pure helpers for the egress-gated threat-intel tool (bin/tools.py).

The tool sends a raw indicator — an IP, domain, or file hash — to an operator-
configured external threat-intelligence endpoint. The indicator is CUSTOMER DATA
and CANNOT be masked (masking 1.2.3.4 -> 1.2.3.x breaks the lookup), so this is
the one agentic tool that deliberately egresses customer data to a third party.
Everything that governs that egress is pure and lives here so
`python copilot_threatintel.py` self-checks offline:

  * classify_indicator / normalize_indicator — recognize ip|domain|hash and
    reject anything else (both a data-quality and an SSRF-injection guard: the
    indicator is charset-validated before it's substituted into the URL).
  * render_endpoint + validate_endpoint_url — vendor-agnostic URL-template
    rendering + an https + host-whitelist SSRF check on the rendered URL.
  * egress_allowed — the policy decision (off by default; only private/airgapped
    unless the operator explicitly allows cloud egress).

Vendor-agnostic by design: `endpoint` is a URL template with a {indicator} (and
optional {kind}) placeholder; the raw JSON response is handed to the LLM to
interpret, so no vendor-specific response schema is baked in. The default host
whitelist carries AbuseIPDB + VirusTotal as placeholders — zero binding.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import quote, urlparse

# SSRF guard: the endpoint is operator-configured but still crosses a trust
# boundary. Default placeholders — override via [threat_intel] allowed_hosts.
DEFAULT_ALLOWED_HOSTS = ("api.abuseipdb.com", "www.virustotal.com", "virustotal.com")

_DOMAIN = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$")
_HASH = re.compile(r"^([A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$")
# Safe indicator charset — what may be substituted into a URL. Anything with a
# slash, ?, &, #, @, %, or space is rejected, so a crafted "indicator" can't
# rewrite the URL path/host or inject query params (SSRF defence in depth).
_SAFE_INDICATOR = re.compile(r"^[A-Za-z0-9._:-]{1,253}$")


def classify_indicator(value) -> str:
    """-> 'ip' | 'domain' | 'hash' | 'unknown'."""
    v = (value or "").strip()
    if not v:
        return "unknown"
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if _HASH.match(v):
        return "hash"
    if _DOMAIN.match(v):
        return "domain"
    return "unknown"


def normalize_indicator(value, kind=""):
    """Return a validated (indicator, kind). Raise ValueError if the indicator
    isn't a clean ip/domain/hash (data-quality + SSRF-injection guard) or the
    requested kind is unsupported."""
    v = (value or "").strip()
    if not _SAFE_INDICATOR.match(v):
        raise ValueError("indicator contains invalid characters")
    detected = classify_indicator(v)
    if detected == "unknown":
        raise ValueError("indicator is not a recognizable ip / domain / hash")
    k = (kind or "").strip().lower() or detected
    if k not in ("ip", "domain", "hash"):
        raise ValueError(f"unsupported kind: {k}")
    return v, k


def parse_allowed_hosts(raw) -> tuple:
    """CSV -> lowercased host tuple; blank -> DEFAULT_ALLOWED_HOSTS."""
    hosts = tuple(h.strip().lower() for h in (raw or "").split(",") if h.strip())
    return hosts or DEFAULT_ALLOWED_HOSTS


def render_endpoint(template, indicator, kind) -> str:
    """Substitute a URL-encoded indicator (and kind) into the endpoint template.
    Raise ValueError if the template has no {indicator} placeholder."""
    if "{indicator}" not in (template or ""):
        raise ValueError("endpoint template must contain {indicator}")
    return (template
            .replace("{indicator}", quote(indicator, safe=""))
            .replace("{kind}", quote(kind or "", safe="")))


def validate_endpoint_url(url, allowed_hosts) -> None:
    """Raise ValueError unless the (rendered) URL is https and its host is in the
    whitelist. Enforced at send time so even a malformed template is caught."""
    parsed = urlparse((url or "").strip())
    if parsed.scheme != "https":
        raise ValueError("endpoint must be https")
    host = (parsed.hostname or "").lower()
    if host not in (allowed_hosts or ()):
        raise ValueError(f"endpoint host not in whitelist: {host or '(empty)'}")


def egress_allowed(enabled, mask_mode, allow_cloud_egress) -> bool:
    """The egress policy. OFF unless enabled. When enabled, private/airgapped
    always egress; cloud (or an unknown mode, treated conservatively as cloud)
    egresses only with an explicit allow_cloud_egress opt-in."""
    if not enabled:
        return False
    mode = (mask_mode or "").strip().lower()
    if mode in ("private", "airgapped"):
        return True
    return bool(allow_cloud_egress)


def clip_response(text, limit=2000) -> str:
    """Bound the external response handed back to the LLM."""
    t = text or ""
    return t if len(t) <= limit else t[:limit] + "...(truncated)"


def demo():
    assert classify_indicator("1.2.3.4") == "ip"
    assert classify_indicator("2001:db8::1") == "ip"
    assert classify_indicator("evil.com") == "domain"
    assert classify_indicator("a" * 64) == "hash"        # sha256
    assert classify_indicator("d41d8cd98f00b204e9800998ecf8427e") == "hash"  # md5
    assert classify_indicator("not a thing") == "unknown"
    assert classify_indicator("") == "unknown"

    assert normalize_indicator("1.2.3.4") == ("1.2.3.4", "ip")
    assert normalize_indicator("Evil.COM", "domain") == ("Evil.COM", "domain")
    # injection-shaped indicators are rejected before they reach a URL
    for bad in ("1.2.3.4/../admin", "a b", "x?redirect=y", "a@b", "%2e%2e"):
        try:
            normalize_indicator(bad)
            assert False, f"should reject {bad!r}"
        except ValueError:
            pass
    # kind must match the supported set
    try:
        normalize_indicator("1.2.3.4", "email")
        assert False
    except ValueError:
        pass

    assert parse_allowed_hosts("") == DEFAULT_ALLOWED_HOSTS
    assert parse_allowed_hosts(" A.com , b.com ,") == ("a.com", "b.com")

    url = render_endpoint("https://api.abuseipdb.com/api/v2/check?ipAddress={indicator}", "1.2.3.4", "ip")
    assert url == "https://api.abuseipdb.com/api/v2/check?ipAddress=1.2.3.4", url
    validate_endpoint_url(url, parse_allowed_hosts(""))
    try:
        render_endpoint("https://x/no-placeholder", "1.2.3.4", "ip")
        assert False
    except ValueError:
        pass
    # SSRF: off-whitelist host + non-https both rejected
    for bad in ("https://evil.com/check?x=1.2.3.4", "http://api.abuseipdb.com/x"):
        try:
            validate_endpoint_url(bad, parse_allowed_hosts(""))
            assert False, f"should reject {bad!r}"
        except ValueError:
            pass

    # egress policy
    assert egress_allowed(False, "airgapped", True) is False        # disabled wins
    assert egress_allowed(True, "private", False) is True
    assert egress_allowed(True, "airgapped", False) is True
    assert egress_allowed(True, "cloud", False) is False            # cloud needs opt-in
    assert egress_allowed(True, "cloud", True) is True
    assert egress_allowed(True, "", False) is False                 # unknown ~ cloud

    assert clip_response("x" * 10, 5) == "xxxxx...(truncated)"
    assert clip_response("short", 100) == "short"
    print("copilot_threatintel self-check OK")


if __name__ == "__main__":
    demo()
