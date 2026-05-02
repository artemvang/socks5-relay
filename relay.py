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
    ResponseReceived,
    StreamEnded,
    StreamReset,
    WindowUpdated,
)
from h2.exceptions import H2Error
from h2.settings import SettingCodes

from protocol import (
    ALPN_PROTOCOLS,
    authority_for,
    h2_ack,
    h2_flush,
    h2_send_data,
    recv_exact,
    set_keepalive,
)

USERNAME = "admin"

# mTLS material. Relay presents relay.{crt,key}; verifies agent client certs
# against ca.crt; tenant id = agent cert subject CN.
RELAY_CERT = "certs/relay.crt"
RELAY_KEY = "certs/relay.key"
AGENT_CA = "certs/ca.crt"

CHUNK = 4096
INITIAL_WINDOW = 1 << 20  # 1 MiB per stream
CONN_WINDOW_BUMP = 16 << 20  # raise conn-level recv window to ~16 MiB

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


@dt.dataclass
class Registry:
    lock: gevent.lock.RLock = dt.field(default_factory=gevent.lock.RLock)
    agents: dict[str, list[AgentConn]] = dt.field(default_factory=dict)
    rr_cursor: dict[str, int] = dt.field(default_factory=dict)


# ── TLS ────────────────────────────────────────────────────────────────────────


def make_server_ssl_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(ALPN_PROTOCOLS)
    ctx.load_cert_chain(certfile=RELAY_CERT, keyfile=RELAY_KEY)
    ctx.load_verify_locations(cafile=AGENT_CA)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def peer_cert_cn(sock: ssl.SSLSocket) -> str | None:
    cert = sock.getpeercert()
    if not cert:
        return None
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return None


# ── H2 stream open/close ───────────────────────────────────────────────────────


def stream_open(conn: AgentConn, host: str, port: int) -> Stream | None:
    """Send CONNECT request headers; register stream; return Stream handle."""
    with conn.write_lock:
        if not conn.alive:
            return None
        sid = conn.h2.get_next_available_stream_id()
        # Extended CONNECT (RFC 8441). h2 lib rejects classic CONNECT — it
        # requires :scheme/:path even with :method=CONNECT, so we use the
        # extended form with :protocol=bytestream as a private TCP marker.
        conn.h2.send_headers(
            sid,
            [
                (":method", "CONNECT"),
                (":scheme", "https"),
                (":path", "/"),
                (":authority", authority_for(host, port)),
                (":protocol", "bytestream"),
            ],
        )
        h2_flush(conn)
        st = Stream(sid=sid)
        conn.streams[sid] = st
        return st


def stream_reset(conn: AgentConn, sid: int) -> None:
    with conn.write_lock:
        if conn.alive and sid in conn.streams:
            with contextlib.suppress(H2Error):
                conn.h2.reset_stream(sid)
                h2_flush(conn)
        conn.streams.pop(sid, None)


# ── H2 reader loop ─────────────────────────────────────────────────────────────


def _dispatch(conn: AgentConn, ev: object) -> None:
    if isinstance(ev, ResponseReceived):
        st = conn.streams.get(ev.stream_id)
        if st is None:
            return
        for k, v in ev.headers:
            if k == ":status":
                with contextlib.suppress(ValueError):
                    st.response_status = int(v)
                break
        st.response_event.set()
    elif isinstance(ev, DataReceived):
        st = conn.streams.get(ev.stream_id)
        if st is not None:
            st.inbox.put((ev.data, ev.flow_controlled_length))
    elif isinstance(ev, (StreamEnded, StreamReset)):
        st = conn.streams.get(ev.stream_id)
        if st is not None:
            st.inbox.put(None)
            st.response_event.set()
    elif isinstance(ev, WindowUpdated):
        conn.flow_event.set()
    elif isinstance(ev, ConnectionTerminated):
        conn.alive = False


def reader_loop(conn: AgentConn) -> None:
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
        LOG.info("reader exit tenant=%r: %s", conn.tenant, e)


# ── registry ───────────────────────────────────────────────────────────────────


@contextlib.contextmanager
def registry_register(reg: Registry, conn: AgentConn) -> t.Generator[None, None, None]:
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
    with reg.lock:
        agents = reg.agents.get(tenant, [])
        live = [a for a in agents if a.alive]
        if not live:
            return None
        cursor = reg.rr_cursor.get(tenant, 0)
        picked = live[cursor % len(live)]
        reg.rr_cursor[tenant] = (cursor + 1) % len(live)
        return picked


# ── agent connection handler ───────────────────────────────────────────────────


def make_agent_handler(reg: Registry):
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

        set_keepalive(sock)
        h2_conn = H2Connection(
            config=H2Configuration(client_side=True, header_encoding="utf-8")
        )
        flow_event = gevent.event.Event()
        flow_event.set()
        conn = AgentConn(
            sock=sock,
            h2=h2_conn,
            write_lock=gevent.lock.RLock(),
            flow_event=flow_event,
            tenant=tenant,
        )

        with conn.write_lock:
            conn.h2.initiate_connection()
            conn.h2.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: INITIAL_WINDOW})
            conn.h2.increment_flow_control_window(CONN_WINDOW_BUMP)
            h2_flush(conn)

        LOG.info("agent connected tenant=%r from %s", tenant, addr)
        with registry_register(reg, conn):
            reader_loop(conn)
        LOG.info("agent disconnected tenant=%r", tenant)

    return handle


# ── SOCKS5 ─────────────────────────────────────────────────────────────────────


def socks_auth(sock: socket.socket) -> str | None:
    try:
        ver, nmethods = recv_exact(sock, 2)
        if ver != 0x05:
            return None
        methods = recv_exact(sock, nmethods)
        if 0x02 not in methods:
            sock.sendall(b"\x05\xff")
            return None
        sock.sendall(b"\x05\x02")
        sub_ver, ulen = recv_exact(sock, 2)
        if sub_ver != 0x01:
            return None
        uname = recv_exact(sock, ulen).decode("utf-8", errors="replace")
        plen = recv_exact(sock, 1)[0]
        tenant = recv_exact(sock, plen).decode("utf-8", errors="replace")
    except (OSError, UnicodeDecodeError):
        return None
    ok = uname == USERNAME
    sock.sendall(b"\x01\x00" if ok else b"\x01\x01")
    return tenant if ok else None


def socks_parse_connect(sock: socket.socket) -> tuple[tuple[str, int] | None, int]:
    ver, cmd, _, atyp = recv_exact(sock, 4)
    if ver != 0x05 or cmd != 0x01:
        return None, SOCKS_NOT_SUPPORTED
    if atyp == 0x01:
        addr = socket.inet_ntop(socket.AF_INET, recv_exact(sock, 4))
    elif atyp == 0x03:
        dlen = recv_exact(sock, 1)[0]
        addr = recv_exact(sock, dlen).decode("utf-8")
    elif atyp == 0x04:
        addr = socket.inet_ntop(socket.AF_INET6, recv_exact(sock, 16))
    else:
        return None, SOCKS_BAD_ATYP
    port = struct.unpack("!H", recv_exact(sock, 2))[0]
    return (addr, port), SOCKS_OK


def socks_reply(code: int) -> bytes:
    return struct.pack("!BBBBIH", 0x05, code, 0x00, 0x01, 0, 0)


def make_socks_handler(reg: Registry):
    def handle(client_sock: socket.socket, _addr: tuple[str, int]) -> None:
        tenant = socks_auth(client_sock)
        if tenant is None:
            return

        try:
            target, status = socks_parse_connect(client_sock)
        except (OSError, ConnectionError, UnicodeDecodeError):
            return
        if target is None:
            with contextlib.suppress(OSError):
                client_sock.sendall(socks_reply(status))
            return

        host, port = target
        set_keepalive(client_sock)

        agent = registry_pick(reg, tenant)
        if agent is None:
            LOG.info("no agent for tenant=%r", tenant)
            with contextlib.suppress(OSError):
                client_sock.sendall(socks_reply(SOCKS_FAIL))
            return

        st = stream_open(agent, host, port)
        if st is None:
            with contextlib.suppress(OSError):
                client_sock.sendall(socks_reply(SOCKS_FAIL))
            return

        LOG.info("opened sid=%d tenant=%r %s:%d", st.sid, tenant, host, port)
        try:
            gevent.wait([st.response_event, agent.dead], count=1)
            if st.response_status != 200:
                with contextlib.suppress(OSError):
                    client_sock.sendall(socks_reply(SOCKS_FAIL))
                return

            with contextlib.suppress(OSError):
                client_sock.sendall(socks_reply(SOCKS_OK))

            def client_to_agent() -> None:
                try:
                    while agent.alive:
                        data = client_sock.recv(CHUNK)
                        if not data:
                            h2_send_data(agent, st.sid, b"", end_stream=True)
                            return
                        if not h2_send_data(agent, st.sid, data):
                            return
                except (OSError, ssl.SSLError):
                    return

            def agent_to_client() -> None:
                try:
                    while agent.alive:
                        item = st.inbox.get()
                        if item is None:
                            return
                        data, flow_len = item
                        client_sock.sendall(data)
                        h2_ack(agent, st.sid, flow_len)
                except (OSError, ssl.SSLError):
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
        gevent.wait()


if __name__ == "__main__":
    main()
