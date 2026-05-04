"""PING idle keepalive: real PING/ACK round-trip through the live tunnel."""

import time

import gevent

import protocol


def _wait(predicate, timeout: float = 3.0, interval: float = 0.02) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        gevent.sleep(interval)
    return False


def test_ping_ack_round_trip_clears_pending_ping(relay_agent):
    """Send a real PING from the relay; agent's h2 auto-acks; relay's reader clears pending_ping."""
    reg = relay_agent["registry"]
    tenant = relay_agent["tenant"]

    with reg.lock:
        rc = reg.agents[tenant][0]

    rc.pending_ping = 999.0  # pretend a ping is outstanding

    with rc.write_lock:
        rc.h2.ping(b"\x00" * 8)
        protocol.h2_flush(rc)

    assert _wait(lambda: rc.pending_ping is None, timeout=3.0), \
        "PingAckReceived dispatch never cleared pending_ping"
