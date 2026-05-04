"""Unit tests for protocol.py helpers — socket primitives, :authority parsing."""

import socket

import pytest

from protocol import (
    authority_for,
    parse_authority,
    recv_exact,
    set_keepalive,
    set_nodelay,
    tenant_label,
)


# ── :authority formatting ──────────────────────────────────────────────────────


def test_authority_for_ipv4():
    assert authority_for("1.2.3.4", 80) == "1.2.3.4:80"


def test_authority_for_domain():
    assert authority_for("example.com", 443) == "example.com:443"


def test_authority_for_ipv6_brackets():
    assert authority_for("::1", 80) == "[::1]:80"
    assert authority_for("2001:db8::1", 443) == "[2001:db8::1]:443"


def test_parse_authority_ipv4():
    assert parse_authority("1.2.3.4:80") == ("1.2.3.4", 80)


def test_parse_authority_domain():
    assert parse_authority("example.com:443") == ("example.com", 443)


def test_parse_authority_ipv6():
    assert parse_authority("[::1]:80") == ("::1", 80)
    assert parse_authority("[2001:db8::1]:443") == ("2001:db8::1", 443)


def test_authority_roundtrip():
    cases = [("1.2.3.4", 80), ("example.com", 443), ("::1", 8080)]
    for host, port in cases:
        assert parse_authority(authority_for(host, port)) == (host, port)


# ── recv_exact ─────────────────────────────────────────────────────────────────


def test_recv_exact_full_read():
    a, b = socket.socketpair()
    try:
        a.sendall(b"hello world")
        assert recv_exact(b, 11) == b"hello world"
    finally:
        a.close()
        b.close()


def test_recv_exact_partial_chunks():
    """Receiver should reassemble across multiple recv calls."""
    a, b = socket.socketpair()
    try:
        # send in pieces
        a.sendall(b"abc")
        a.sendall(b"defghij")
        assert recv_exact(b, 10) == b"abcdefghij"
    finally:
        a.close()
        b.close()


def test_recv_exact_short_read_raises():
    a, b = socket.socketpair()
    try:
        a.sendall(b"abc")
        a.close()  # signal EOF
        with pytest.raises(ConnectionError):
            recv_exact(b, 10)
    finally:
        b.close()


# ── socket option helpers ──────────────────────────────────────────────────────


def test_set_keepalive_enables_so_keepalive():
    """``getsockopt`` returns OS-defined truthy values (1 on Linux, larger on macOS)."""
    s = socket.socket()
    try:
        set_keepalive(s)
        assert s.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) != 0
    finally:
        s.close()


def test_set_nodelay_enables_tcp_nodelay():
    s = socket.socket()
    try:
        set_nodelay(s)
        assert s.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) != 0
    finally:
        s.close()


# ── tenant_label ───────────────────────────────────────────────────────────────


def test_tenant_label_format():
    """Returns ``t:<8 hex chars>``."""
    label = tenant_label("hunter2")
    assert label.startswith("t:")
    assert len(label) == 10
    assert all(c in "0123456789abcdef" for c in label[2:])


def test_tenant_label_stable_across_calls():
    """Same input → same label, every time."""
    assert tenant_label("acme") == tenant_label("acme")


def test_tenant_label_does_not_leak_input():
    """Label must not contain the raw tenant id (it's the SOCKS5 password)."""
    secret = "super-secret-tenant-id"
    label = tenant_label(secret)
    assert secret not in label
    assert tenant_label("alice") != tenant_label("bob")
