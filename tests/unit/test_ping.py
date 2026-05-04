"""PING idle keepalive: pinger_loop unit tests (no live connection)."""

import struct
from typing import cast

import gevent
from hyperframe.frame import Frame, PingFrame

import protocol

from .conftest import build_fake_conn, wait_until


def test_pinger_sends_ping_frame_with_timestamp_payload(monkeypatch):
    """First iteration writes one PING frame whose 8-byte payload is a monotonic timestamp."""
    monkeypatch.setattr(protocol, "PING_INTERVAL", 1.0)  # long enough to not loop twice
    conn = build_fake_conn()

    g = gevent.spawn(protocol.pinger_loop, cast(protocol.H2Conn, conn))
    try:
        assert wait_until(lambda: bool(conn.sock.sent))

        f, body_len = Frame.parse_frame_header(memoryview(bytes(conn.sock.sent[:9])))
        assert isinstance(f, PingFrame)
        f.parse_body(memoryview(bytes(conn.sock.sent[9 : 9 + body_len])))
        assert "ACK" not in f.flags  # outbound PING, not an ACK

        ts = struct.unpack("!d", f.opaque_data)[0]
        assert ts > 0
        assert conn.pending_ping == ts
    finally:
        conn.alive = False
        g.kill(block=True)


def test_pinger_times_out_when_ack_does_not_arrive(monkeypatch):
    """Without anything clearing pending_ping, the pinger declares the conn dead."""
    monkeypatch.setattr(protocol, "PING_INTERVAL", 0.1)
    conn = build_fake_conn()

    g = gevent.spawn(protocol.pinger_loop, cast(protocol.H2Conn, conn))
    try:
        assert wait_until(lambda: not conn.alive, timeout=1.0)
        assert conn.sock.shutdown_called
    finally:
        g.kill(block=True)


def test_pinger_continues_when_pending_ping_is_cleared(monkeypatch):
    """If something (the reader) clears pending_ping each cycle, pinger keeps looping."""
    monkeypatch.setattr(protocol, "PING_INTERVAL", 0.05)
    conn = build_fake_conn()

    pings_seen: list[float] = []

    def ack_simulator() -> None:
        # Mimic the reader_loop's PingAckReceived case clearing pending_ping.
        while conn.alive:
            ts = conn.pending_ping
            if ts is not None:
                pings_seen.append(ts)
                conn.pending_ping = None
            gevent.sleep(0.005)

    ack_g = gevent.spawn(ack_simulator)
    pinger_g = gevent.spawn(protocol.pinger_loop, cast(protocol.H2Conn, conn))
    try:
        gevent.sleep(0.4)  # ≥ 6 ping cycles
        assert conn.alive, "pinger killed conn despite acks"
        assert not conn.sock.shutdown_called
        assert len(pings_seen) >= 3, f"expected ≥3 pings, saw {len(pings_seen)}"
        assert pings_seen == sorted(pings_seen)
    finally:
        conn.alive = False
        pinger_g.kill(block=True)
        ack_g.kill(block=True)


def test_pinger_exits_promptly_when_alive_set_false(monkeypatch):
    """Toggling conn.alive=False externally lets pinger exit on its next check."""
    monkeypatch.setattr(protocol, "PING_INTERVAL", 0.05)
    conn = build_fake_conn()

    g = gevent.spawn(protocol.pinger_loop, cast(protocol.H2Conn, conn))
    try:
        gevent.sleep(0.02)  # let pinger send first PING
        conn.alive = False
        g.join(timeout=1.0)
        assert g.dead
        # We did not hit the timeout-shutdown branch (alive was set externally).
        assert not conn.sock.shutdown_called
    finally:
        g.kill(block=True)
