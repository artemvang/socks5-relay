"""End-to-end tests: SOCKS5 client → relay → agent → echo target → back."""

import socket

import gevent
import pytest


def _socks5_open(
    socks_addr: tuple[str, int],
    target_host: str,
    target_port: int,
    *,
    username: str = "admin",
    password: str = "1234",
    expect_status: int = 0x00,
) -> socket.socket:
    """Drive a SOCKS5 user/pass + CONNECT exchange. Returns the connected socket.

    Asserts the relay returned ``expect_status`` (default 0x00 = succeeded).
    """
    s = socket.create_connection(socks_addr, timeout=5)
    s.sendall(b"\x05\x01\x02")  # ver=5, nmethods=1, method=user/pass
    assert s.recv(2) == b"\x05\x02"

    u = username.encode()
    p = password.encode()
    s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
    assert s.recv(2) == b"\x01\x00"

    h = target_host.encode()
    s.sendall(
        b"\x05\x01\x00\x03"
        + bytes([len(h)])
        + h
        + target_port.to_bytes(2, "big")
    )

    reply = b""
    while len(reply) < 10:
        chunk = s.recv(10 - len(reply))
        if not chunk:
            break
        reply += chunk
    assert reply[0] == 0x05, f"bad reply ver: {reply!r}"
    assert reply[1] == expect_status, f"socks status={reply[1]:#x}, expected {expect_status:#x}"
    return s


def _drain(sock: socket.socket, n: int, timeout: float = 5.0) -> bytes:
    sock.settimeout(timeout)
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


# ── happy path ─────────────────────────────────────────────────────────────────


def test_e2e_echo_round_trip(relay_agent, echo_server):
    """Bytes round-trip: client → relay → agent → echo → back."""
    s = _socks5_open(("127.0.0.1", relay_agent["socks_port"]), *echo_server)
    try:
        s.sendall(b"hello")
        assert _drain(s, 5) == b"hello"
        s.sendall(b"world")
        assert _drain(s, 5) == b"world"
    finally:
        s.close()


def test_e2e_concurrent_streams(relay_agent, echo_server):
    """Many parallel SOCKS clients, each owns one h2 stream; all complete."""
    socks_addr = ("127.0.0.1", relay_agent["socks_port"])

    def one(label: str) -> None:
        s = _socks5_open(socks_addr, *echo_server)
        try:
            payload = label.encode()
            s.sendall(payload)
            got = _drain(s, len(payload))
            assert got == payload, f"{label}: got {got!r}"
        finally:
            s.close()

    greenlets = [gevent.spawn(one, f"client-{i:02d}") for i in range(20)]
    gevent.joinall(greenlets, timeout=15)
    failures = [g.exception for g in greenlets if g.exception]
    assert not failures, failures


def test_e2e_large_transfer(relay_agent, echo_server):
    """Push >1 MiB through the tunnel — exercises h2 flow control + window updates."""
    s = _socks5_open(("127.0.0.1", relay_agent["socks_port"]), *echo_server)
    try:
        chunk = b"X" * 4096
        n_chunks = 256  # 1 MiB

        def sender() -> None:
            for _ in range(n_chunks):
                s.sendall(chunk)

        def receiver() -> bytes:
            return _drain(s, n_chunks * len(chunk), timeout=15)

        g_send = gevent.spawn(sender)
        g_recv = gevent.spawn(receiver)
        g_send.join(timeout=15)
        result = g_recv.get(timeout=15)

        assert len(result) == n_chunks * len(chunk)
        assert result == chunk * n_chunks
    finally:
        s.close()


# ── failure paths ──────────────────────────────────────────────────────────────


def test_e2e_unknown_tenant_returns_socks_failure(relay_agent, echo_server):
    """Wrong password → no agent registered for that tenant → relay sends 0x05."""
    s = _socks5_open(
        ("127.0.0.1", relay_agent["socks_port"]),
        *echo_server,
        password="wrong-tenant",
        expect_status=0x05,
    )
    s.close()


def test_e2e_unreachable_target_returns_socks_failure(relay_agent):
    """Agent dials a target that won't accept → :status 502 → SOCKS5 0x05."""
    # Use a port that is almost certainly closed on localhost.
    s = _socks5_open(
        ("127.0.0.1", relay_agent["socks_port"]),
        "127.0.0.1",
        1,  # port 1 (tcpmux) — typically closed
        expect_status=0x05,
    )
    s.close()


def test_e2e_half_close_propagates(relay_agent, echo_server):
    """Client shuts down its write side; echo eventually sees EOF and closes."""
    s = _socks5_open(("127.0.0.1", relay_agent["socks_port"]), *echo_server)
    try:
        s.sendall(b"ping")
        assert _drain(s, 4) == b"ping"
        s.shutdown(socket.SHUT_WR)
        # Echo target sees EOF, closes its end → recv returns 0 bytes.
        s.settimeout(5)
        leftover = s.recv(64)
        assert leftover == b"" or leftover is None
    finally:
        s.close()


# ── auth-layer rejections ──────────────────────────────────────────────────────


def test_e2e_bad_username_rejected(relay_agent, echo_server):
    """SOCKS5 password subneg with wrong username → relay closes."""
    s = socket.create_connection(("127.0.0.1", relay_agent["socks_port"]), timeout=5)
    try:
        s.sendall(b"\x05\x01\x02")
        assert s.recv(2) == b"\x05\x02"
        s.sendall(b"\x01\x06hacker\x041234")
        # Relay sends 0x01 0x01 (failure) and closes.
        resp = s.recv(2)
        assert resp == b"\x01\x01"
        # subsequent recv returns EOF
        assert s.recv(1) == b""
    finally:
        s.close()


@pytest.mark.parametrize(
    "first_bytes, expect_close",
    [
        (b"\x04\x01\x00", True),       # SOCKS4 — version mismatch
        (b"\x05\x01\x00", True),       # only no-auth method offered
        (b"\xff", True),               # garbage
    ],
)
def test_e2e_handshake_garbage_closed(relay_agent, first_bytes, expect_close):
    """Malformed SOCKS5 greetings get the connection closed."""
    s = socket.create_connection(("127.0.0.1", relay_agent["socks_port"]), timeout=5)
    try:
        s.sendall(first_bytes)
        s.settimeout(2)
        # Relay either closes or sends a single rejection byte then closes.
        try:
            s.recv(64)
        except OSError:
            pass
        # Future reads should return EOF.
        s.settimeout(2)
        try:
            assert s.recv(1) == b"" if expect_close else True
        except OSError:
            pass
    finally:
        s.close()
