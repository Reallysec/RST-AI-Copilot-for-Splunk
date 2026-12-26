# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Generic webhook SSRF: the hostname is resolved at send time, every address
must be public, and the connection is pinned to the checked IP (no second DNS
lookup for a rebinding server to answer)."""
from __future__ import annotations

import ipaddress
import socket

import pytest

import copilot_channels as ch


class _Resp:
    status_code, text = 200, ""


def _dns(monkeypatch, *addrs):
    def fake(host, port, *a, **k):
        if not addrs:
            raise socket.gaierror("no such host")
        return [(socket.AF_INET6 if ":" in a_ else socket.AF_INET, socket.SOCK_STREAM, 6, "",
                 (a_, port)) for a_ in addrs]
    monkeypatch.setattr(ch.socket, "getaddrinfo", fake)


@pytest.fixture
def sent(monkeypatch):
    seen = []

    class _S:
        def __init__(self, hostname):
            self.hostname = hostname

        def post(self, url, **kw):
            seen.append((self.hostname, url, kw))
            return _Resp()

    monkeypatch.setattr(ch, "_pinned_session", _S)
    return seen


@pytest.mark.parametrize("addrs", [
    ("127.0.0.1",), ("10.1.2.3",), ("169.254.169.254",), ("100.64.0.1",),
    ("93.184.216.34", "192.168.1.5"),   # one bad answer among good ones
    ("::1",), ("::ffff:10.0.0.1",), ("fe80::1%3",), ("0.0.0.0",),
])
def test_internal_resolution_rejected(monkeypatch, sent, addrs):
    _dns(monkeypatch, *addrs)
    with pytest.raises(ch.ChannelError) as ei:
        ch.send({"channel": "webhook", "webhook_url": "https://hook.example.com/x"}, {"a": 1})
    assert ei.value.code == "webhook_url_private" and ei.value.retryable is False
    assert sent == []


def test_public_resolution_pinned_to_checked_ip(monkeypatch, sent):
    _dns(monkeypatch, "93.184.216.34")
    ch.send({"channel": "webhook", "webhook_url": "https://hook.example.com:8443/x?y=1"}, {"a": 1})
    hostname, url, kw = sent[0]
    assert hostname == "hook.example.com"
    assert url == "https://93.184.216.34:8443/x?y=1"
    assert kw["headers"]["Host"] == "hook.example.com:8443"
    assert kw["allow_redirects"] is False


def test_ipv6_pinned_with_brackets(monkeypatch, sent):
    _dns(monkeypatch, "2606:2800:220:1:248:1893:25c8:1946")
    ch.send({"channel": "webhook", "webhook_url": "https://hook.example.com/x"}, {})
    assert sent[0][1] == "https://[2606:2800:220:1:248:1893:25c8:1946]/x"
    assert sent[0][2]["headers"]["Host"] == "hook.example.com"


def test_dns_failure_is_retryable(monkeypatch, sent):
    _dns(monkeypatch)
    with pytest.raises(ch.ChannelError) as ei:
        ch.send({"channel": "webhook", "webhook_url": "https://hook.example.com/x"}, {})
    assert ei.value.retryable is True and sent == []


def test_pinned_session_verifies_against_hostname():
    s = ch._pinned_session("hook.example.com")
    kw = s.get_adapter("https://1.2.3.4/").poolmanager.connection_pool_kw
    assert kw["server_hostname"] == kw["assert_hostname"] == "hook.example.com"


def test_userinfo_kept_when_pinned(monkeypatch, sent):
    _dns(monkeypatch, "93.184.216.34")
    ch.send({"channel": "webhook", "webhook_url": "https://u:p@hook.example.com/x"}, {})
    assert sent[0][1] == "https://u:p@93.184.216.34/x"
    assert sent[0][2]["headers"]["Host"] == "hook.example.com"


@pytest.mark.parametrize("addr", [
    "64:ff9b::a00:1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe",  # NAT64 -> 10/8, loopback, metadata
    "64:ff9b:1::808:808",                                        # local-use NAT64: always refused
    "2002:a00:1::1", "2002:7f00:1::1",                           # 6to4 wrapping private / loopback
    "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001::1",           # Teredo
])
def test_embedded_ipv4_translations_rejected(monkeypatch, sent, addr):
    assert ch._is_internal(ipaddress.ip_address(addr))
    with pytest.raises(ValueError):
        ch._guard_url(f"https://[{addr}]/x")
    _dns(monkeypatch, addr)  # a hostname resolving to one is refused at send time too
    with pytest.raises(ch.ChannelError):
        ch.send({"channel": "webhook", "webhook_url": "https://hook.example.com/x"}, {})
    assert sent == []


def test_nat64_to_public_ipv4_allowed():
    assert not ch._is_internal(ipaddress.ip_address("64:ff9b::808:808"))
