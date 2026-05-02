"""GOAWAY frame coverage: helper unit test + integration via relay/agent fixture."""

import dataclasses as dt
import time
from typing import cast

import gevent
import gevent.event
import gevent.lock
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from hyperframe.frame import Frame, GoAwayFrame

import agent
import protocol


def _wait(predicate, timeout: float = 5.0, interval: float = 0.05) -> bool:
    """Poll ``predicate`` until it returns truthy or ``timeout`` elapses."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        gevent.sleep(interval)
    return False


# ── unit: h2_goaway emits a real GOAWAY frame on the wire ──────────────────────


class _FakeSock:
    def __init__(self) -> None:
        self.sent = bytearray()

    def sendall(self, data: bytes) -> None:
        self.sent.extend(data)


@dt.dataclass
class _FakeConn:
    h2: H2Connection
    sock: _FakeSock
    write_lock: gevent.lock.RLock
    flow_event: gevent.event.Event
    alive: bool
    streams: dict[int, object]
    pending_ping: float | None = None


def _build_fake_conn(client_side: bool = True) -> _FakeConn:
    h2_conn = H2Connection(config=H2Configuration(client_side=client_side))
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


def _decode_goaway(buf: bytes) -> GoAwayFrame:
    f, body_length = Frame.parse_frame_header(memoryview(buf[:9]))
    assert isinstance(f, GoAwayFrame), f"expected GoAwayFrame, got {type(f).__name__}"
    f.parse_body(memoryview(buf[9 : 9 + body_length]))
    return f


# _FakeConn is a duck-typed stand-in for an H2Conn; its sock is a sendall-only
# stub, not an ssl.SSLSocket. Cast at call sites so ty doesn't try to enforce
# the full Protocol contract on test infrastructure.


def test_h2_goaway_emits_goaway_frame_no_error():
    conn = _build_fake_conn()
    protocol.h2_goaway(cast(protocol.H2Conn, conn), error_code=ErrorCodes.NO_ERROR)
    frame = _decode_goaway(bytes(conn.sock.sent))
    assert frame.error_code == int(ErrorCodes.NO_ERROR)


def test_h2_goaway_emits_protocol_error_code():
    conn = _build_fake_conn()
    protocol.h2_goaway(cast(protocol.H2Conn, conn), error_code=ErrorCodes.PROTOCOL_ERROR)
    frame = _decode_goaway(bytes(conn.sock.sent))
    assert frame.error_code == int(ErrorCodes.PROTOCOL_ERROR)


def test_h2_goaway_noop_when_conn_dead():
    """If alive is already False, h2_goaway should not write anything."""
    conn = _build_fake_conn()
    conn.alive = False
    protocol.h2_goaway(cast(protocol.H2Conn, conn))
    assert bytes(conn.sock.sent) == b""


# ── integration: receive side honours GOAWAY ──────────────────────────────────


def test_agent_goaway_deregisters_at_relay(relay_agent):
    """Agent → relay GOAWAY: relay's AgentConn deregisters from the Registry.

    We track object identity rather than count because the agent's supervisor
    reconnects quickly (1s backoff) and refills the registry with new objects.
    """
    reg = relay_agent["registry"]
    tenant = relay_agent["tenant"]

    with reg.lock:
        original = list(reg.agents.get(tenant, []))
    assert original

    one_agent_conn = next(iter(agent.LIVE_CONNS.values()))
    protocol.h2_goaway(one_agent_conn)

    def some_original_dropped() -> bool:
        with reg.lock:
            current = reg.agents.get(tenant, [])
        return any(c not in current for c in original)

    assert _wait(some_original_dropped, timeout=5), \
        "relay never deregistered the original AgentConn"


def test_relay_goaway_marks_agent_alive_false(relay_agent):
    """Relay → agent GOAWAY: the targeted agent-side Conn flips alive=False.

    Holds the original Conn refs so the assertion is immune to supervisor
    reconnects repopulating LIVE_CONNS with fresh objects.
    """
    reg = relay_agent["registry"]
    tenant = relay_agent["tenant"]

    with reg.lock:
        relay_conn = reg.agents[tenant][0]

    initial_agent_conns = list(agent.LIVE_CONNS.values())
    assert initial_agent_conns

    protocol.h2_goaway(relay_conn)

    def some_original_died() -> bool:
        return any(not c.alive for c in initial_agent_conns)

    assert _wait(some_original_died, timeout=5), \
        "no original agent Conn flipped alive=False"


def test_goaway_triggers_agent_reconnect(relay_agent):
    """After GOAWAY drops every existing AgentConn, supervisors reconnect with fresh ones."""
    reg = relay_agent["registry"]
    tenant = relay_agent["tenant"]

    with reg.lock:
        before = list(reg.agents.get(tenant, []))
    assert before, "no agents registered initially"

    for c in before:
        protocol.h2_goaway(c)

    def all_originals_dropped() -> bool:
        with reg.lock:
            current = reg.agents.get(tenant, [])
        return all(c not in current for c in before)

    assert _wait(all_originals_dropped, timeout=5)

    def fresh_conn_appeared() -> bool:
        with reg.lock:
            current = reg.agents.get(tenant, [])
        return any(c not in before for c in current)

    assert _wait(fresh_conn_appeared, timeout=10), "no fresh AgentConn after reconnect"


def test_goaway_does_not_break_other_agent_slots(relay_agent):
    """Sending GOAWAY on one slot must not affect the others."""
    reg = relay_agent["registry"]
    tenant = relay_agent["tenant"]

    with reg.lock:
        all_conns = list(reg.agents.get(tenant, []))
    assert len(all_conns) >= 2

    target = all_conns[0]
    survivors = all_conns[1:]
    protocol.h2_goaway(target)

    def target_gone() -> bool:
        with reg.lock:
            return target not in reg.agents.get(tenant, [])

    assert _wait(target_gone, timeout=5)

    # Survivors should still be alive and registered.
    with reg.lock:
        current = reg.agents.get(tenant, [])
    for s in survivors:
        assert s in current, "GOAWAY on one slot leaked into another"
        assert s.alive
