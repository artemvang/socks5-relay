"""Unit tests for SOCKS5 auth + CONNECT parsing on the relay."""

import socket

import pytest

from relay import (
    SOCKS_BAD_ATYP,
    SOCKS_NOT_SUPPORTED,
    SOCKS_OK,
    socks_auth,
    socks_parse_connect,
    socks_reply,
)


def _make_pair(payload: bytes):
    """Return (relay_sock, client_sock) with ``payload`` already in the relay's recv buffer.

    ``client_sock`` stays open so the relay can ``sendall`` replies without hitting
    a broken pipe; the test reads back via ``_collect_replies``.
    """
    client_sock, relay_sock = socket.socketpair()
    client_sock.sendall(payload)
    return relay_sock, client_sock


def _collect_replies(sock: socket.socket, timeout: float = 0.2) -> bytes:
    """Read whatever bytes the peer has sent so far. Stops on timeout/EOF."""
    sock.settimeout(timeout)
    out = bytearray()
    try:
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            out.extend(chunk)
    except OSError:
        pass
    return bytes(out)


# ── socks_auth ─────────────────────────────────────────────────────────────────


def test_socks_auth_returns_password_as_tenant():
    """Greeting (user/pass method), then auth (admin/<tenant>) → returns tenant."""
    relay_sock, client_sock = _make_pair(
        b"\x05\x01\x02"  # ver=5, nmethods=1, method=user/pass
        b"\x01\x05admin\x08mytenant"  # ver=1, ulen=5, "admin", plen=8, "mytenant"
    )
    try:
        assert socks_auth(relay_sock) == "mytenant"
        # method-pick (0x05 0x02) + auth-success (0x01 0x00).
        assert _collect_replies(client_sock) == b"\x05\x02\x01\x00"
    finally:
        relay_sock.close()
        client_sock.close()


def test_socks_auth_rejects_no_user_pass_method():
    """Client offers only no-auth (0x00); we require user/pass (0x02)."""
    relay_sock, client_sock = _make_pair(b"\x05\x01\x00")
    try:
        assert socks_auth(relay_sock) is None
        assert _collect_replies(client_sock) == b"\x05\xff"
    finally:
        relay_sock.close()
        client_sock.close()


def test_socks_auth_rejects_wrong_username():
    """Username must be ``admin``; anything else fails."""
    relay_sock, client_sock = _make_pair(
        b"\x05\x01\x02"
        b"\x01\x06hacker\x041234"
    )
    try:
        assert socks_auth(relay_sock) is None
        assert _collect_replies(client_sock) == b"\x05\x02\x01\x01"
    finally:
        relay_sock.close()
        client_sock.close()


def test_socks_auth_rejects_bad_socks_version():
    relay_sock, client_sock = _make_pair(b"\x04\x01\x02")  # SOCKS4
    try:
        assert socks_auth(relay_sock) is None
    finally:
        relay_sock.close()
        client_sock.close()


# ── socks_parse_connect ────────────────────────────────────────────────────────


def _parse_with(payload: bytes):
    relay_sock, client_sock = _make_pair(payload)
    try:
        return socks_parse_connect(relay_sock)
    finally:
        relay_sock.close()
        client_sock.close()


def test_parse_connect_ipv4():
    body = b"\x05\x01\x00\x01" + bytes([1, 2, 3, 4]) + (80).to_bytes(2, "big")
    target, status = _parse_with(body)
    assert status == SOCKS_OK
    assert target == ("1.2.3.4", 80)


def test_parse_connect_domain():
    host = b"example.com"
    body = b"\x05\x01\x00\x03" + bytes([len(host)]) + host + (443).to_bytes(2, "big")
    target, status = _parse_with(body)
    assert status == SOCKS_OK
    assert target == ("example.com", 443)


def test_parse_connect_ipv6():
    ipv6 = bytes(15) + b"\x01"  # ::1
    body = b"\x05\x01\x00\x04" + ipv6 + (80).to_bytes(2, "big")
    target, status = _parse_with(body)
    assert status == SOCKS_OK
    assert target == ("::1", 80)


def test_parse_connect_rejects_unknown_atyp():
    target, status = _parse_with(b"\x05\x01\x00\x09")
    assert target is None
    assert status == SOCKS_BAD_ATYP


def test_parse_connect_rejects_non_connect_command():
    """cmd=0x02 (BIND) is not supported; we only do CONNECT (0x01)."""
    target, status = _parse_with(b"\x05\x02\x00\x01" + bytes(4) + b"\x00\x00")
    assert target is None
    assert status == SOCKS_NOT_SUPPORTED


# ── socks_reply ────────────────────────────────────────────────────────────────


def test_socks_reply_format():
    r = socks_reply(SOCKS_OK)
    assert r == b"\x05\x00\x00\x01" + b"\x00" * 4 + b"\x00\x00"
    assert len(r) == 10


@pytest.mark.parametrize("code", [SOCKS_OK, 0x01, 0x05, SOCKS_BAD_ATYP])
def test_socks_reply_encodes_code(code: int):
    r = socks_reply(code)
    assert r[1] == code
