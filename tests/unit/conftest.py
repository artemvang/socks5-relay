"""Shared unit-test scaffolding: stub sock + duck-typed conn for protocol helpers."""

import dataclasses as dt
import time

import gevent
import gevent.event
import gevent.lock
from h2.config import H2Configuration
from h2.connection import H2Connection


class FakeSock:
    """sock-shaped stub: captures sendall, records shutdown."""

    def __init__(self) -> None:
        self.sent = bytearray()
        self.shutdown_called = False

    def sendall(self, data: bytes) -> None:
        self.sent.extend(data)

    def shutdown(self, _how: int) -> None:
        self.shutdown_called = True


@dt.dataclass
class FakeConn:
    """Duck-typed H2Conn for protocol helper tests."""

    h2: H2Connection
    sock: FakeSock
    write_lock: gevent.lock.RLock
    flow_event: gevent.event.Event
    alive: bool
    streams: dict[int, object]
    pending_ping: float | None = None


def build_fake_conn(client_side: bool = True) -> FakeConn:
    h2_conn = H2Connection(config=H2Configuration(client_side=client_side))
    h2_conn.initiate_connection()
    h2_conn.data_to_send()  # discard preface + initial SETTINGS
    return FakeConn(
        h2=h2_conn,
        sock=FakeSock(),
        write_lock=gevent.lock.RLock(),
        flow_event=gevent.event.Event(),
        alive=True,
        streams={},
    )


def wait_until(predicate, timeout: float = 2.0, interval: float = 0.02) -> bool:
    """Poll ``predicate`` until truthy or ``timeout`` elapses."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        gevent.sleep(interval)
    return False
