from gevent import monkey

monkey.patch_all()

import contextlib
import dataclasses as dt
import logging
import socket
import ssl
import struct
import typing as t

import gevent
import gevent.event
import gevent.lock
import gevent.queue
import gevent.server
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import (
    ConnectionTerminated,
    DataReceived,
    PingAckReceived,
    PushedStreamReceived,
    RemoteSettingsChanged,
    ResponseReceived,
    StreamEnded,
    StreamReset,
    WindowUpdated,
)
from h2.errors import ErrorCodes
from h2.exceptions import H2Error, ProtocolError
from h2.settings import SettingCodes

import protocol

USERNAME: str = "admin"

# mTLS material. Relay presents relay.{crt,key}; verifies agent client certs
# against ca.crt; tenant id = agent cert subject CN.
RELAY_CERT: str = "certs/relay.crt"
RELAY_KEY: str = "certs/relay.key"
AGENT_CA: str = "certs/ca.crt"

SOCKS_OK = 0x00
SOCKS_FAIL = 0x05
SOCKS_NOT_SUPPORTED = 0x07
SOCKS_BAD_ATYP = 0x08

LOG = logging.getLogger("relay")


# ── data classes ───────────────────────────────────────────────────────────────


@dt.dataclass(slots=True)
class Stream:
    sid: int
    inbox: gevent.queue.Queue = dt.field(default_factory=gevent.queue.Queue)
    response_event: gevent.event.Event = dt.field(default_factory=gevent.event.Event)
    response_status: int = 0


@dt.dataclass(slots=True)
class AgentConn:
    sock: ssl.SSLSocket
    h2: H2Connection
    write_lock: gevent.lock.RLock
    flow_event: gevent.event.Event
    tenant: str
    streams: dict[int, Stream] = dt.field(default_factory=dict)
    alive: bool = True
    dead: gevent.event.Event = dt.field(default_factory=gevent.event.Event)
    pending_ping: float | None = None


@dt.dataclass
class Registry:
    lock: gevent.lock.RLock = dt.field(default_factory=gevent.lock.RLock)
    agents: dict[str, list[AgentConn]] = dt.field(default_factory=dict)
    rr_cursor: dict[str, int] = dt.field(default_factory=dict)


# ── TLS ────────────────────────────────────────────────────────────────────────


def make_server_ssl_context() -> ssl.SSLContext:
    """Build the mTLS server context for the agent listener (TLS 1.3 + ALPN h2)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(protocol.ALPN_PROTOCOLS)
    ctx.load_cert_chain(certfile=RELAY_CERT, keyfile=RELAY_KEY)
    ctx.load_verify_locations(cafile=AGENT_CA)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def peer_cert_cn(sock: ssl.SSLSocket) -> str | None:
    """Return the verified peer certificate's subject CN, or ``None`` if absent."""
    cert = sock.getpeercert()
    if not cert:
        return None
    return next(
        (v for rdn in cert.get("subject", ()) for k, v in rdn if k == "commonName"),
        None,
    )


# ── H2 stream open/close ───────────────────────────────────────────────────────


def stream_open(conn: AgentConn, host: str, port: int) -> Stream | None:
    """Send extended-CONNECT (RFC 8441) headers; register stream; return Stream handle.

    h2 rejects classic CONNECT (RFC 7540 §8.3) — it requires :scheme/:path even
    with :method=CONNECT. Use the extended form with :protocol=bytestream as a
    private TCP marker.
    """
    with conn.write_lock:
        if not conn.alive:
            return None
        sid = conn.h2.get_next_available_stream_id()
        conn.h2.send_headers(
            sid,
            [
                (":method", "CONNECT"),
                (":scheme", "https"),
                (":path", "/"),
                (":authority", protocol.authority_for(host, port)),
                (":protocol", "bytestream"),
            ],
        )
        protocol.h2_flush(conn)
        st = Stream(sid=sid)
        conn.streams[sid] = st
        return st


def stream_reset(conn: AgentConn, sid: int) -> None:
    """Send RST_STREAM and remove the stream from ``conn``. Idempotent."""
    with conn.write_lock:
        if conn.alive and sid in conn.streams:
            with contextlib.suppress(H2Error):
                conn.h2.reset_stream(sid)
                protocol.h2_flush(conn)
        conn.streams.pop(sid, None)


# ── H2 reader loop ─────────────────────────────────────────────────────────────


def _dispatch(conn: AgentConn, ev: object) -> None:
    """Apply one h2 event to ``conn``: route data to streams, update flow state."""
    match ev:
        case ResponseReceived(stream_id=sid, headers=headers) if sid in conn.streams:
            st = conn.streams[sid]
            st.response_status = next((int(v) for k, v in headers if k == ":status"), 0)
            st.response_event.set()
        case DataReceived(stream_id=sid, data=data, flow_controlled_length=flow_len):
            st = conn.streams.get(sid)
            if st is not None:
                st.inbox.put((data, flow_len))
        case StreamEnded(stream_id=sid) | StreamReset(stream_id=sid):
            st = conn.streams.get(sid)
            if st is not None:
                st.inbox.put(None)
                st.response_event.set()
        case WindowUpdated() | RemoteSettingsChanged():
            # WindowUpdated: peer added credit. RemoteSettingsChanged: peer
            # may have raised INITIAL_WINDOW_SIZE which retroactively grows
            # all live streams' send windows. Either way: wake stalled writers.
            conn.flow_event.set()
        case PushedStreamReceived(pushed_stream_id=pushed_sid):
            # We disable push via SETTINGS_ENABLE_PUSH=0; if a peer pushes
            # anyway, kill the stream rather than leak it.
            with conn.write_lock:
                with contextlib.suppress(H2Error):
                    conn.h2.reset_stream(pushed_sid)
                    protocol.h2_flush(conn)
        case PingAckReceived():
            conn.pending_ping = None
        case ConnectionTerminated():
            conn.alive = False


def reader_loop(conn: AgentConn) -> None:
    """Drain bytes from ``conn.sock``, feed them to h2, and dispatch events until close."""
    try:
        while conn.alive:
            data = conn.sock.recv(65536)
            if not data:
                break
            with conn.write_lock:
                events = conn.h2.receive_data(data)
                protocol.h2_flush(conn)
            for ev in events:
                _dispatch(conn, ev)
    except ProtocolError as e:
        LOG.info("reader protocol error tenant=%r: %s", conn.tenant, e)
        protocol.h2_goaway(conn, ErrorCodes.PROTOCOL_ERROR)
    except (OSError, H2Error) as e:
        LOG.info("reader exit tenant=%r: %s", conn.tenant, e)


# ── registry ───────────────────────────────────────────────────────────────────


@contextlib.contextmanager
def registry_register(reg: Registry, conn: AgentConn) -> t.Generator[None, None, None]:
    """Add ``conn`` to ``reg`` for its tenant; on exit, deregister and tear down streams."""
    with reg.lock:
        reg.agents.setdefault(conn.tenant, []).append(conn)
    try:
        yield
    finally:
        with reg.lock:
            lst = reg.agents.get(conn.tenant, [])
            if conn in lst:
                lst.remove(conn)
            if not lst:
                reg.agents.pop(conn.tenant, None)
                reg.rr_cursor.pop(conn.tenant, None)
        conn.alive = False
        conn.dead.set()
        conn.flow_event.set()
        for st in list(conn.streams.values()):
            st.inbox.put(None)
            st.response_event.set()
        conn.streams.clear()


def registry_pick(reg: Registry, tenant: str) -> AgentConn | None:
    """Round-robin pick of a live agent connection for ``tenant``, or ``None`` if none registered."""
    with reg.lock:
        live = [a for a in reg.agents.get(tenant, ()) if a.alive]
        if not live:
            return None
        cursor = reg.rr_cursor.get(tenant, 0) % len(live)
        reg.rr_cursor[tenant] = (cursor + 1) % len(live)
        return live[cursor]


# ── agent connection handler ───────────────────────────────────────────────────


def make_agent_handler(reg: Registry):
    """Build the StreamServer handler for inbound agent TLS connections on :5556."""

    def handle(sock: socket.socket, addr: tuple[str, int]) -> None:
        if not isinstance(sock, ssl.SSLSocket):
            return
        if sock.selected_alpn_protocol() != "h2":
            LOG.warning("agent %s: ALPN != h2; rejecting", addr)
            return
        tenant = peer_cert_cn(sock)
        if not tenant:
            LOG.warning("agent %s: no peer cert CN; rejecting", addr)
            return

        protocol.set_keepalive(sock)
        protocol.set_nodelay(sock)
        flow_event = gevent.event.Event()
        flow_event.set()
        conn = AgentConn(
            sock=sock,
            h2=H2Connection(
                config=H2Configuration(client_side=True, header_encoding="utf-8")
            ),
            write_lock=gevent.lock.RLock(),
            flow_event=flow_event,
            tenant=tenant,
        )

        with conn.write_lock:
            conn.h2.initiate_connection()
            conn.h2.update_settings(
                {
                    SettingCodes.INITIAL_WINDOW_SIZE: protocol.INITIAL_WINDOW,
                    # h2 default for clients is 1; we never want push.
                    SettingCodes.ENABLE_PUSH: 0,
                }
            )
            conn.h2.increment_flow_control_window(protocol.CONN_WINDOW_BUMP)
            protocol.h2_flush(conn)

        LOG.info("agent connected tenant=%r from %s", tenant, addr)
        pinger = gevent.spawn(protocol.pinger_loop, conn, f"tenant={tenant!r}")
        try:
            with registry_register(reg, conn):
                reader_loop(conn)
        finally:
            pinger.kill(block=False)
        LOG.info("agent disconnected tenant=%r", tenant)

    return handle


# ── SOCKS5 ─────────────────────────────────────────────────────────────────────


def socks_auth(sock: socket.socket) -> str | None:
    """Run the SOCKS5 user/pass subnegotiation. Return the password (tenant id) on success."""
    try:
        ver, nmethods = protocol.recv_exact(sock, 2)
        if ver != 0x05:
            return None
        methods = protocol.recv_exact(sock, nmethods)
        if 0x02 not in methods:
            sock.sendall(b"\x05\xff")
            return None
        sock.sendall(b"\x05\x02")
        sub_ver, ulen = protocol.recv_exact(sock, 2)
        if sub_ver != 0x01:
            return None
        uname = protocol.recv_exact(sock, ulen).decode("utf-8", errors="replace")
        plen = protocol.recv_exact(sock, 1)[0]
        tenant = protocol.recv_exact(sock, plen).decode("utf-8", errors="replace")
    except (OSError, UnicodeDecodeError):
        return None
    ok = uname == USERNAME
    sock.sendall(b"\x01\x00" if ok else b"\x01\x01")
    return tenant if ok else None


def socks_parse_connect(sock: socket.socket) -> tuple[tuple[str, int] | None, int]:
    """Parse a SOCKS5 CONNECT request."""
    ver, cmd, _, atyp = protocol.recv_exact(sock, 4)
    if ver != 0x05 or cmd != 0x01:
        return None, SOCKS_NOT_SUPPORTED
    match atyp:
        case 0x01:
            addr = socket.inet_ntop(socket.AF_INET, protocol.recv_exact(sock, 4))
        case 0x03:
            dlen = protocol.recv_exact(sock, 1)[0]
            addr = protocol.recv_exact(sock, dlen).decode("utf-8")
        case 0x04:
            addr = socket.inet_ntop(socket.AF_INET6, protocol.recv_exact(sock, 16))
        case _:
            return None, SOCKS_BAD_ATYP
    port = struct.unpack("!H", protocol.recv_exact(sock, 2))[0]
    return (addr, port), SOCKS_OK


def socks_reply(code: int) -> bytes:
    """Build a SOCKS5 CONNECT reply packet with bind addr/port zeroed out."""
    return struct.pack("!BBBBIH", 0x05, code, 0x00, 0x01, 0, 0)


def _send_socks_reply(sock: socket.socket, code: int) -> None:
    """Best-effort send of a SOCKS5 reply; swallow errors when the client is gone."""
    with contextlib.suppress(OSError):
        sock.sendall(socks_reply(code))


def make_socks_handler(reg: Registry):
    """Build the StreamServer handler for inbound SOCKS5 client connections on :5555."""

    def handle(client_sock: socket.socket, _addr: tuple[str, int]) -> None:
        tenant = socks_auth(client_sock)
        if tenant is None:
            return

        try:
            target, status = socks_parse_connect(client_sock)
        except (OSError, UnicodeDecodeError):
            return
        if target is None:
            _send_socks_reply(client_sock, status)
            return

        host, port = target
        protocol.set_keepalive(client_sock)
        protocol.set_nodelay(client_sock)

        agent = registry_pick(reg, tenant)
        if agent is None:
            LOG.info("no agent for tenant=%r", tenant)
            _send_socks_reply(client_sock, SOCKS_FAIL)
            return

        st = stream_open(agent, host, port)
        if st is None:
            _send_socks_reply(client_sock, SOCKS_FAIL)
            return

        LOG.info("opened sid=%d tenant=%r %s:%d", st.sid, tenant, host, port)
        try:
            gevent.wait([st.response_event, agent.dead], count=1)
            if st.response_status != 200:
                _send_socks_reply(client_sock, SOCKS_FAIL)
                return

            _send_socks_reply(client_sock, SOCKS_OK)

            def client_to_agent() -> None:
                try:
                    while agent.alive:
                        data = client_sock.recv(protocol.CHUNK)
                        if not data:
                            protocol.h2_send_data(agent, st.sid, b"", end_stream=True)
                            return
                        if not protocol.h2_send_data(agent, st.sid, data):
                            return
                except OSError:
                    return

            def agent_to_client() -> None:
                try:
                    while agent.alive:
                        item = st.inbox.get()
                        if item is None:
                            return
                        data, flow_len = item
                        client_sock.sendall(data)
                        protocol.h2_ack(agent, st.sid, flow_len)
                except OSError:
                    return

            g1 = gevent.spawn(client_to_agent)
            g2 = gevent.spawn(agent_to_client)
            try:
                gevent.wait([g1, g2, agent.dead], count=1)
            finally:
                gevent.killall([g1, g2], block=True)
                stream_reset(agent, st.sid)
                LOG.info("closed sid=%d", st.sid)
        finally:
            agent.streams.pop(st.sid, None)

    return handle


# ── main ───────────────────────────────────────────────────────────────────────


def main() -> None:
    """Bring up the SOCKS5 (:5555) and agent (:5556) listeners and run forever."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    reg = Registry()
    agent_ssl = make_server_ssl_context()

    socks_server = gevent.server.StreamServer(
        ("0.0.0.0", 5555), make_socks_handler(reg)
    )
    agent_server = gevent.server.StreamServer(
        ("0.0.0.0", 5556), make_agent_handler(reg), ssl_context=agent_ssl
    )
    LOG.info("SOCKS on :5555 (plaintext), agent on :5556 (mTLS+H2)")

    with socks_server, agent_server:
        socks_server.start()
        agent_server.start()
        try:
            gevent.wait()
        except KeyboardInterrupt:
            LOG.info("graceful shutdown: stop accept, GOAWAY agents, drain")
            # Refuse new connections but keep existing handlers running so the
            # GOAWAY frame + in-flight streams can finish.
            socks_server.stop_accepting()
            agent_server.stop_accepting()
            with reg.lock:
                live_agents = [a for lst in reg.agents.values() for a in lst]
            for a in live_agents:
                protocol.h2_goaway(a)
            gevent.sleep(2)  # drain in-flight streams; `with` exit then kills the rest


if __name__ == "__main__":
    main()
