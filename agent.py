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
    RequestReceived,
    StreamEnded,
    StreamReset,
    WindowUpdated,
)
from h2.exceptions import H2Error
from h2.settings import SettingCodes

from protocol import (
    ALPN_PROTOCOLS,
    h2_ack,
    h2_flush,
    h2_send_data,
    parse_authority,
    set_keepalive,
)

RELAY_HOST = "localhost"
RELAY_PORT = 5556
CONNECT_TIMEOUT = 30.0
POOL_SIZE = 8
MAX_BACKOFF = 30.0
CHUNK = 4096
INITIAL_WINDOW = 1 << 20
CONN_WINDOW_BUMP = 16 << 20

# mTLS material. Agent presents agent-<tenant>.{crt,key}; verifies relay cert
# against ca.crt. Tenant id = agent cert subject CN.
AGENT_CERT = "certs/agent-1234.crt"
AGENT_KEY = "certs/agent-1234.key"
RELAY_CA = "certs/ca.crt"
RELAY_SNI = "relay"

LOG = logging.getLogger("agent")


# ── data classes ───────────────────────────────────────────────────────────────


@dt.dataclass(slots=True)
class Stream:
    sid: int
    inbox: gevent.queue.Queue = dt.field(default_factory=gevent.queue.Queue)


@dt.dataclass
class Conn:
    slot_id: int
    sock: ssl.SSLSocket
    h2: H2Connection
    write_lock: gevent.lock.RLock = dt.field(default_factory=gevent.lock.RLock)
    flow_event: gevent.event.Event = dt.field(default_factory=gevent.event.Event)
    streams: dict[int, tuple[Stream, gevent.Greenlet]] = dt.field(default_factory=dict)
    alive: bool = True


# ── TLS ────────────────────────────────────────────────────────────────────────


def make_client_ssl_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(ALPN_PROTOCOLS)
    ctx.load_cert_chain(certfile=AGENT_CERT, keyfile=AGENT_KEY)
    ctx.load_verify_locations(cafile=RELAY_CA)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


# ── stream handler (per CONNECT request) ───────────────────────────────────────


def _send_status(conn: Conn, sid: int, status: str, end_stream: bool = True) -> None:
    with conn.write_lock:
        if not conn.alive:
            return
        with contextlib.suppress(H2Error):
            conn.h2.send_headers(sid, [(":status", status)], end_stream=end_stream)
            h2_flush(conn)


def stream_handler(conn: Conn, st: Stream, method: str, authority: str) -> None:
    if method != "CONNECT" or not authority:
        _send_status(conn, st.sid, "400")
        return

    try:
        host, port = parse_authority(authority)
    except (ValueError, IndexError):
        _send_status(conn, st.sid, "400")
        return

    LOG.info("sid=%d CONNECT %s:%d", st.sid, host, port)
    try:
        remote = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
    except (OSError, socket.timeout) as e:
        LOG.info("sid=%d connect failed: %s", st.sid, e)
        _send_status(conn, st.sid, "502")
        return

    remote.settimeout(None)
    set_keepalive(remote)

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
            except (OSError, ssl.SSLError):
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
            except (OSError, ssl.SSLError):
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


def _dispatch(conn: Conn, ev: object) -> None:
    if isinstance(ev, RequestReceived):
        sid = ev.stream_id
        method = ""
        authority = ""
        for k, v in ev.headers:
            if k == ":method":
                method = v
            elif k == ":authority":
                authority = v
        st = Stream(sid=sid)
        g = gevent.spawn(stream_handler, conn, st, method, authority)
        g.link(lambda _gl, s=sid: conn.streams.pop(s, None))
        conn.streams[sid] = (st, g)
    elif isinstance(ev, DataReceived):
        entry = conn.streams.get(ev.stream_id)
        if entry is not None:
            entry[0].inbox.put((ev.data, ev.flow_controlled_length))
    elif isinstance(ev, StreamEnded):
        entry = conn.streams.get(ev.stream_id)
        if entry is not None:
            entry[0].inbox.put(None)
    elif isinstance(ev, StreamReset):
        entry = conn.streams.pop(ev.stream_id, None)
        if entry is not None:
            entry[0].inbox.put(None)
            entry[1].kill(block=False)
    elif isinstance(ev, WindowUpdated):
        conn.flow_event.set()
    elif isinstance(ev, ConnectionTerminated):
        conn.alive = False


def reader_loop(conn: Conn) -> None:
    try:
        while True:
            data = conn.sock.recv(65536)
            if not data:
                break
            with conn.write_lock:
                events = conn.h2.receive_data(data)
                h2_flush(conn)
            for ev in events:
                _dispatch(conn, ev)
    except (OSError, ssl.SSLError, H2Error) as e:
        LOG.info("slot=%d reader exit: %s", conn.slot_id, e)


# ── connection lifecycle ───────────────────────────────────────────────────────


def run_one_connection(slot_id: int, ctx: ssl.SSLContext) -> None:
    raw = socket.create_connection((RELAY_HOST, RELAY_PORT))
    try:
        sock = ctx.wrap_socket(raw, server_hostname=RELAY_SNI)
    except (ssl.SSLError, OSError):
        raw.close()
        raise

    if sock.selected_alpn_protocol() != "h2":
        sock.close()
        raise RuntimeError(f"alpn != h2: {sock.selected_alpn_protocol()!r}")

    set_keepalive(sock)
    h2_conn = H2Connection(
        config=H2Configuration(client_side=False, header_encoding="utf-8")
    )
    flow_event = gevent.event.Event()
    flow_event.set()
    conn = Conn(slot_id=slot_id, sock=sock, h2=h2_conn, flow_event=flow_event)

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

    try:
        reader_loop(conn)
    finally:
        conn.alive = False
        conn.flow_event.set()
        pending = list(conn.streams.values())
        for st, g in pending:
            st.inbox.put(None)
            g.kill(block=False)
        gevent.joinall([g for _, g in pending], timeout=5)
        conn.streams.clear()
        with contextlib.suppress(OSError):
            sock.close()


def slot_supervisor(
    slot_id: int, ctx: ssl.SSLContext, stop: gevent.event.Event
) -> None:
    backoff = 1.0

    while not stop.is_set():
        try:
            run_one_connection(slot_id, ctx)
            backoff = 1.0
        except (OSError, ssl.SSLError, RuntimeError, H2Error) as e:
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
        LOG.info("shutting down")
        stop.set()
        gevent.joinall(supervisors, timeout=1)


if __name__ == "__main__":
    main()
