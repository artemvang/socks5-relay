"""Shared helpers used by relay and agent.

Caller MUST run ``gevent.monkey.patch_all()`` before importing this module —
otherwise ``socket`` here binds to the unpatched stdlib and blocks the hub.
"""

import contextlib
import socket
import ssl
import typing as t

import gevent.event
import gevent.lock
from h2.connection import H2Connection
from h2.exceptions import H2Error

# ALPN advertised on the agent ↔ relay TLS connection.
ALPN_PROTOCOLS = ["h2"]

# Per-side socket read size for client/target traffic.
CHUNK = 4096
# Per-stream HTTP/2 receive window (advertised via SETTINGS_INITIAL_WINDOW_SIZE).
INITIAL_WINDOW = 1 << 20
# Connection-level receive window bump applied at startup (default is 64 KiB).
CONN_WINDOW_BUMP = 16 << 20


# ── socket helpers ─────────────────────────────────────────────────────────────


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly ``n`` bytes from ``sock`` or raise ``ConnectionError`` on short read."""
    buf = bytearray(n)
    view = memoryview(buf)
    pos = 0
    while pos < n:
        got = sock.recv_into(view[pos:])
        if not got:
            raise ConnectionError(f"short read: wanted {n}, got {pos}")
        pos += got
    return bytes(buf)


def set_keepalive(sock: socket.socket) -> None:
    """Enable TCP keepalive with aggressive probe timing for fast dead-peer detection."""
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    with contextlib.suppress(OSError, AttributeError):
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)


# ── HTTP/2 :authority formatting ───────────────────────────────────────────────


def authority_for(host: str, port: int) -> str:
    """Format host:port for HTTP/2 :authority. Brackets IPv6 literals."""
    if ":" in host:
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def parse_authority(s: str) -> tuple[str, int]:
    """Split an HTTP/2 :authority value into (host, port). Strips IPv6 brackets."""
    if s.startswith("["):
        end = s.index("]")
        return s[1:end], int(s[end + 2 :])
    host, _, port = s.rpartition(":")
    return host, int(port)


# ── HTTP/2 IO helpers ──────────────────────────────────────────────────────────
# Both sides share a single H2Connection, a write lock that serializes any
# state mutation + sock.sendall, and a connection-wide event pulsed on
# WindowUpdated to wake stalled writers.


class H2Conn(t.Protocol):
    """Structural type for the per-connection state passed to h2_* helpers.

    Both relay's AgentConn and agent's Conn satisfy this protocol.
    """

    h2: H2Connection
    sock: ssl.SSLSocket
    write_lock: gevent.lock.RLock
    flow_event: gevent.event.Event
    alive: bool

    # Read-only / covariant: helpers only do `sid in conn.streams`.
    @property
    def streams(self) -> t.Container[int]: ...


def h2_flush(conn: H2Conn) -> None:
    """Send any pending H2 bytes. MUST hold conn.write_lock."""
    out = conn.h2.data_to_send()
    if out:
        conn.sock.sendall(out)


def h2_send_data(conn: H2Conn, sid: int, data: bytes, end_stream: bool = False) -> bool:
    """Push bytes to a stream, blocking on flow control. Returns False if stream is gone."""
    pos = 0
    n = len(data)
    while pos < n and conn.alive:
        with conn.write_lock:
            if sid not in conn.streams:
                return False
            window = conn.h2.local_flow_control_window(sid)
            if window > 0:
                max_frame = conn.h2.max_outbound_frame_size
                chunk = min(n - pos, window, max_frame)
                final = end_stream and (pos + chunk == n)
                conn.h2.send_data(sid, data[pos : pos + chunk], end_stream=final)
                h2_flush(conn)
                pos += chunk
                continue
        # window is 0; clear-then-recheck-then-wait, woken by reader on WINDOW_UPDATE.
        conn.flow_event.clear()
        if conn.h2.local_flow_control_window(sid) > 0:
            continue
        conn.flow_event.wait()
    if end_stream and n == 0 and conn.alive:
        with conn.write_lock:
            if sid in conn.streams:
                with contextlib.suppress(H2Error):
                    conn.h2.end_stream(sid)
                    h2_flush(conn)
    return conn.alive


def h2_ack(conn: H2Conn, sid: int, flow_length: int) -> None:
    """Ack consumed bytes back to peer (sends WINDOW_UPDATE if needed)."""
    if flow_length <= 0:
        return
    with conn.write_lock:
        if not conn.alive:
            return
        with contextlib.suppress(H2Error):
            conn.h2.acknowledge_received_data(flow_length, sid)
            h2_flush(conn)
