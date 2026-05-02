from gevent import monkey

monkey.patch_all()

import contextlib
import dataclasses as dt
import logging
import random
import socket
import ssl

import gevent
import gevent.event
import gevent.lock
import gevent.queue
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import (
    ConnectionTerminated,
    DataReceived,
    PingAckReceived,
    RemoteSettingsChanged,
    RequestReceived,
    StreamEnded,
    StreamReset,
    WindowUpdated,
)
from h2.errors import ErrorCodes
from h2.exceptions import H2Error, ProtocolError
from h2.settings import SettingCodes

from protocol import (
    ALPN_PROTOCOLS,
    CHUNK,
    CONN_WINDOW_BUMP,
    INITIAL_WINDOW,
    h2_ack,
    h2_flush,
    h2_goaway,
    h2_send_data,
    parse_authority,
    pinger_loop,
    set_keepalive,
    set_nodelay,
)

RELAY_HOST = "localhost"
RELAY_PORT = 5556
CONNECT_TIMEOUT = 30.0
POOL_SIZE = 8
MAX_BACKOFF = 30.0

# mTLS material. Agent presents agent-<tenant>.{crt,key}; verifies relay cert
# against ca.crt. Tenant id = agent cert subject CN.
AGENT_CERT = "certs/agent-1234.crt"
AGENT_KEY = "certs/agent-1234.key"
RELAY_CA = "certs/ca.crt"
RELAY_SNI = "relay"

LOG = logging.getLogger("agent")

# Live connections by slot id; populated by run_one_connection so main() can
# fan a GOAWAY out to every slot during graceful shutdown.
LIVE_CONNS: dict[int, "Conn"] = {}


# ── data classes ───────────────────────────────────────────────────────────────


@dt.dataclass(slots=True)
class Stream:
    sid: int
    inbox: gevent.queue.Queue = dt.field(default_factory=gevent.queue.Queue)
    greenlet: gevent.Greenlet | None = None


@dt.dataclass
class Conn:
    slot_id: int
    sock: ssl.SSLSocket
    h2: H2Connection
    write_lock: gevent.lock.RLock = dt.field(default_factory=gevent.lock.RLock)
    flow_event: gevent.event.Event = dt.field(default_factory=gevent.event.Event)
    streams: dict[int, Stream] = dt.field(default_factory=dict)
    alive: bool = True
    pending_ping: float | None = None


# ── TLS ────────────────────────────────────────────────────────────────────────


def make_client_ssl_context() -> ssl.SSLContext:
    """Build the mTLS client context used for outbound agent → relay connections."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(ALPN_PROTOCOLS)
    ctx.load_cert_chain(certfile=AGENT_CERT, keyfile=AGENT_KEY)
    ctx.load_verify_locations(cafile=RELAY_CA)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


# ── stream handler (per CONNECT request) ───────────────────────────────────────


def send_status(conn: Conn, sid: int, status: str, end_stream: bool = True) -> None:
    """Send a HEADERS frame with only ``:status`` set; used for early-rejection responses."""
    with conn.write_lock:
        if not conn.alive:
            return
        with contextlib.suppress(H2Error):
            conn.h2.send_headers(sid, [(":status", status)], end_stream=end_stream)
            h2_flush(conn)


def stream_handler(conn: Conn, st: Stream, method: str, authority: str) -> None:
    """Service one CONNECT stream: dial the target, send :status 200, pump bytes both ways."""
    if method != "CONNECT" or not authority:
        send_status(conn, st.sid, "400")
        return

    try:
        host, port = parse_authority(authority)
    except (ValueError, IndexError):
        send_status(conn, st.sid, "400")
        return

    LOG.info("sid=%d CONNECT %s:%d", st.sid, host, port)
    try:
        remote = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
    except OSError as e:
        LOG.info("sid=%d connect failed: %s", st.sid, e)
        send_status(conn, st.sid, "502")
        return

    remote.settimeout(None)
    set_keepalive(remote)
    set_nodelay(remote)

    try:
        with conn.write_lock:
            if not conn.alive:
                return
            conn.h2.send_headers(st.sid, [(":status", "200")])
            h2_flush(conn)

        def stream_to_remote() -> None:
            try:
                while conn.alive:
                    item = st.inbox.get()
                    if item is None:
                        with contextlib.suppress(OSError):
                            remote.shutdown(socket.SHUT_WR)
                        return
                    data, flow_len = item
                    remote.sendall(data)
                    h2_ack(conn, st.sid, flow_len)
            except OSError:
                return

        def remote_to_stream() -> None:
            try:
                while conn.alive:
                    data = remote.recv(CHUNK)
                    if not data:
                        h2_send_data(conn, st.sid, b"", end_stream=True)
                        return
                    if not h2_send_data(conn, st.sid, data):
                        return
            except OSError:
                return

        g1 = gevent.spawn(stream_to_remote)
        g2 = gevent.spawn(remote_to_stream)
        try:
            gevent.wait([g1, g2], count=1)
        finally:
            gevent.killall([g1, g2], block=True)
            with conn.write_lock:
                if conn.alive and st.sid in conn.streams:
                    with contextlib.suppress(H2Error):
                        conn.h2.reset_stream(st.sid)
                        h2_flush(conn)
    finally:
        remote.close()


# ── reader loop ────────────────────────────────────────────────────────────────


def _spawn_stream(conn: Conn, sid: int, headers: list[tuple[str, str]]) -> Stream:
    """Register a new stream for ``sid`` and spawn its handler greenlet."""
    hdrs = dict(headers)
    st = Stream(sid=sid)
    conn.streams[sid] = st
    g = gevent.spawn(
        stream_handler, conn, st, hdrs.get(":method", ""), hdrs.get(":authority", "")
    )
    g.link(lambda _gl: conn.streams.pop(sid, None))
    st.greenlet = g
    return st


def _dispatch(conn: Conn, ev: object) -> None:
    """Apply one h2 event to ``conn``: open new streams, route data, update flow state."""
    match ev:
        case RequestReceived(stream_id=sid, headers=headers):
            _spawn_stream(conn, sid, headers)
        case DataReceived(stream_id=sid, data=data, flow_controlled_length=flow_len):
            st = conn.streams.get(sid)
            if st is not None:
                st.inbox.put((data, flow_len))
        case StreamEnded(stream_id=sid):
            st = conn.streams.get(sid)
            if st is not None:
                st.inbox.put(None)
        case StreamReset(stream_id=sid):
            st = conn.streams.pop(sid, None)
            if st is not None:
                st.inbox.put(None)
                if st.greenlet is not None:
                    st.greenlet.kill(block=False)
        case WindowUpdated() | RemoteSettingsChanged():
            # WindowUpdated: peer added credit. RemoteSettingsChanged: peer
            # may have raised INITIAL_WINDOW_SIZE which retroactively grows
            # all live streams' send windows. Either way: wake stalled writers.
            conn.flow_event.set()
        case PingAckReceived():
            conn.pending_ping = None
        case ConnectionTerminated():
            conn.alive = False


def reader_loop(conn: Conn) -> None:
    """Drain bytes from ``conn.sock``, feed them to h2, and dispatch events until close."""
    try:
        while conn.alive:
            data = conn.sock.recv(65536)
            if not data:
                break
            with conn.write_lock:
                events = conn.h2.receive_data(data)
                h2_flush(conn)
            for ev in events:
                _dispatch(conn, ev)
    except ProtocolError as e:
        LOG.info("slot=%d reader protocol error: %s", conn.slot_id, e)
        h2_goaway(conn, ErrorCodes.PROTOCOL_ERROR)
    except (OSError, H2Error) as e:
        LOG.info("slot=%d reader exit: %s", conn.slot_id, e)


# ── connection lifecycle ───────────────────────────────────────────────────────


def run_one_connection(slot_id: int, ctx: ssl.SSLContext) -> None:
    """Open one mTLS+H2 connection to the relay and run its reader loop until it dies."""
    raw = socket.create_connection((RELAY_HOST, RELAY_PORT))
    try:
        sock = ctx.wrap_socket(raw, server_hostname=RELAY_SNI)
    except OSError:
        raw.close()
        raise

    if sock.selected_alpn_protocol() != "h2":
        sock.close()
        raise RuntimeError(f"alpn != h2: {sock.selected_alpn_protocol()!r}")

    set_keepalive(sock)
    set_nodelay(sock)
    flow_event = gevent.event.Event()
    flow_event.set()
    conn = Conn(
        slot_id=slot_id,
        sock=sock,
        h2=H2Connection(
            config=H2Configuration(client_side=False, header_encoding="utf-8")
        ),
        flow_event=flow_event,
    )

    with conn.write_lock:
        conn.h2.initiate_connection()
        # ENABLE_CONNECT_PROTOCOL=1 lets the relay use extended CONNECT
        # (RFC 8441); INITIAL_WINDOW_SIZE bumps per-stream recv window.
        conn.h2.update_settings(
            {
                SettingCodes.INITIAL_WINDOW_SIZE: INITIAL_WINDOW,
                SettingCodes.ENABLE_CONNECT_PROTOCOL: 1,
            }
        )
        conn.h2.increment_flow_control_window(CONN_WINDOW_BUMP)
        h2_flush(conn)

    LOG.info("slot=%d connected (TLS %s)", slot_id, sock.version())

    LIVE_CONNS[slot_id] = conn
    pinger = gevent.spawn(pinger_loop, conn, f"slot={slot_id}")
    try:
        reader_loop(conn)
    finally:
        LIVE_CONNS.pop(slot_id, None)
        pinger.kill(block=False)
        conn.alive = False
        conn.flow_event.set()
        pending = list(conn.streams.values())
        for st in pending:
            st.inbox.put(None)
            if st.greenlet is not None:
                st.greenlet.kill(block=False)
        gevent.joinall(
            [st.greenlet for st in pending if st.greenlet is not None], timeout=5
        )
        conn.streams.clear()
        with contextlib.suppress(OSError):
            sock.close()


def slot_supervisor(
    slot_id: int, ctx: ssl.SSLContext, stop: gevent.event.Event
) -> None:
    """Keep one pool slot connected; reconnect with jittered exponential backoff on failure."""
    backoff = 1.0
    while not stop.is_set():
        try:
            run_one_connection(slot_id, ctx)
            backoff = 1.0
        except (OSError, RuntimeError, H2Error) as e:
            sleep_s = backoff * random.uniform(0.5, 1.5)
            LOG.info("slot=%d %s; reconnecting in %.1fs", slot_id, e, sleep_s)
            if stop.wait(timeout=sleep_s):
                return
            backoff = min(backoff * 2, MAX_BACKOFF)
        except Exception:
            LOG.exception("slot=%d unexpected error", slot_id)
            if stop.wait(timeout=5.0):
                return


# ── main ───────────────────────────────────────────────────────────────────────


def main() -> None:
    """Spawn ``POOL_SIZE`` slot supervisors and wait for them (Ctrl-C to stop)."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")

    ctx = make_client_ssl_context()
    stop = gevent.event.Event()
    supervisors = [
        gevent.spawn(slot_supervisor, i, ctx, stop) for i in range(POOL_SIZE)
    ]
    LOG.info("pool size=%d cert=%s", POOL_SIZE, AGENT_CERT)

    try:
        gevent.joinall(supervisors)
    except KeyboardInterrupt:
        LOG.info("graceful shutdown: GOAWAY all slots, drain, exit")
        stop.set()
        for conn in list(LIVE_CONNS.values()):
            h2_goaway(conn)
        gevent.sleep(2)  # drain in-flight streams
        gevent.joinall(supervisors, timeout=1)


if __name__ == "__main__":
    main()
