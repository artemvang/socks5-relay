"""PING idle keepalive: pinger_loop unit tests + a real PING/ACK integration test."""

import dataclasses as dt
import struct
import time
from typing import cast

import gevent
import gevent.event
import gevent.lock
from h2.config import H2Configuration
from h2.connection import H2Connection
from hyperframe.frame import Frame, PingFrame

import protocol


def _wait(predicate, timeout: float = 2.0, interval: float = 0.02) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        gevent.sleep(interval)
    return False


# ── unit: pinger_loop helper ───────────────────────────────────────────────────


class _FakeSock:
    """Minimal sock-shaped object: captures sendall + records shutdown."""

    def __init__(self) -> None:
        self.sent = bytearray()
        self.shutdown_called = False

    def sendall(self, data: bytes) -> None:
        self.sent.extend(data)

    def shutdown(self, _how: int) -> None:
        self.shutdown_called = True


@dt.dataclass
class _FakeConn:
    h2: H2Connection
    sock: _FakeSock
    write_lock: gevent.lock.RLock
    flow_event: gevent.event.Event
    alive: bool
    streams: dict[int, object]
    pending_ping: float | None = None


def _build_fake_conn() -> _FakeConn:
    h2_conn = H2Connection(config=H2Configuration(client_side=True))
    h2_conn.initiate_connection()
    h2_conn.data_to_send()  # discard preface + initial SETTINGS
    return _FakeConn(
        h2=h2_conn,
        sock=_FakeSock(),
        write_lock=gevent.lock.RLock(),
        flow_event=gevent.event.Event(),
        alive=True,
        streams={},
    )


def test_pinger_sends_ping_frame_with_timestamp_payload(monkeypatch):
    """First iteration writes one PING frame whose 8-byte payload is a monotonic timestamp."""
    monkeypatch.setattr(protocol, "PING_INTERVAL", 1.0)  # long enough to not loop twice
    conn = _build_fake_conn()

    g = gevent.spawn(protocol.pinger_loop, cast(protocol.H2Conn, conn))
    try:
        # Wait for the first PING to be flushed.
        assert _wait(lambda: bool(conn.sock.sent))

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
    conn = _build_fake_conn()

    g = gevent.spawn(protocol.pinger_loop, cast(protocol.H2Conn, conn))
    try:
        # Wait for: send-ping → sleep(0.1) → check → mark dead + shutdown.
        assert _wait(lambda: not conn.alive, timeout=1.0)
        assert conn.sock.shutdown_called
    finally:
        g.kill(block=True)


def test_pinger_continues_when_pending_ping_is_cleared(monkeypatch):
    """If something (the reader) clears pending_ping each cycle, pinger keeps looping."""
    monkeypatch.setattr(protocol, "PING_INTERVAL", 0.05)
    conn = _build_fake_conn()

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
        # Timestamps should be monotonically increasing.
        assert pings_seen == sorted(pings_seen)
    finally:
        conn.alive = False
        pinger_g.kill(block=True)
        ack_g.kill(block=True)


def test_pinger_exits_promptly_when_alive_set_false(monkeypatch):
    """Toggling conn.alive=False externally lets pinger exit on its next check."""
    monkeypatch.setattr(protocol, "PING_INTERVAL", 0.05)
    conn = _build_fake_conn()

    g = gevent.spawn(protocol.pinger_loop, cast(protocol.H2Conn, conn))
    try:
        gevent.sleep(0.02)  # let pinger send first PING
        conn.alive = False
        # Within one PING_INTERVAL the pinger's `if not conn.alive: return` fires.
        g.join(timeout=1.0)
        assert g.dead
        # We did not hit the timeout-shutdown branch (alive was set externally).
        assert not conn.sock.shutdown_called
    finally:
        g.kill(block=True)


# ── integration: real PING/ACK round-trip through the live tunnel ──────────────


def test_ping_ack_round_trip_clears_pending_ping(relay_agent):
    """Send a real PING from the relay; agent's h2 auto-acks; relay's reader clears pending_ping."""
    reg = relay_agent["registry"]
    tenant = relay_agent["tenant"]

    with reg.lock:
        rc = reg.agents[tenant][0]

    # Pretend a ping is outstanding.
    rc.pending_ping = 999.0

    # Drive a real PING; peer's h2 will respond with PING+ACK.
    with rc.write_lock:
        rc.h2.ping(b"\x00" * 8)
        protocol.h2_flush(rc)

    # Reader will see PingAckReceived and clear pending_ping.
    assert _wait(lambda: rc.pending_ping is None, timeout=3.0), \
        "PingAckReceived dispatch never cleared pending_ping"
