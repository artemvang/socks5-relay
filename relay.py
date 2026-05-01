from gevent import monkey

monkey.patch_all()

import typing as t
import contextlib
import logging
import socket
import ssl
import dataclasses as dt

import gevent
import gevent.event
import gevent.lock
import gevent.queue
import gevent.server

from protocol import (
    EOF,
    WINDOW_UPDATE_STRUCT,
    FrameType,
    Window,
    read_frame,
    recv_exact,
    set_keepalive,
    window_add,
    window_record,
    window_take,
    write_frame,
)

USERNAME = "admin"
AGENT_HANDSHAKE_TIMEOUT = 30.0

# mTLS material. Relay presents relay.{crt,key}; verifies agent client certs
# against ca.crt; tenant id = agent cert subject CN.
RELAY_CERT = "certs/relay.crt"
RELAY_KEY = "certs/relay.key"
AGENT_CA = "certs/ca.crt"

LOG = logging.getLogger("relay")


# ── data classes ───────────────────────────────────────────────────────────────
# Pure data containers — no business logic. All behaviour lives in functions below.


@dt.dataclass(slots=True)
class Session:
    sid: int
    inbox: gevent.queue.Queue = dt.field(default_factory=gevent.queue.Queue)
    window: Window = dt.field(default_factory=Window)


@dt.dataclass(slots=True)
class Agent:
    sock: socket.socket
    tenant: str
    write_lock: gevent.lock.RLock
    sessions: dict[int, Session] = dt.field(default_factory=dict)
    alive: bool = True
    dead: gevent.event.Event = dt.field(default_factory=gevent.event.Event)
    next_sid: int = 0


@dt.dataclass
class Registry:
    lock: gevent.lock.RLock = dt.field(default_factory=gevent.lock.RLock)
    agents: dict[str, list[Agent]] = dt.field(default_factory=dict)
    rr_cursor: dict[str, int] = dt.field(default_factory=dict)


# ── TLS ────────────────────────────────────────────────────────────────────────


def make_server_ssl_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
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
                LOG.info("LOL %s", key)
                return value
    return None


# ── agent operations ───────────────────────────────────────────────────────────


@contextlib.contextmanager
def agent_new_session(agent: Agent) -> t.Generator[Session, None, None]:
    sid = agent.next_sid
    agent.next_sid = (sid + 1) & 0xFFFFFFFF
    sess = Session(sid=sid)
    agent.sessions[sid] = sess
    try:
        yield sess
    finally:
        agent.sessions.pop(sid, None)


# ── registry operations ────────────────────────────────────────────────────────


@contextlib.contextmanager
def registry_new_agent(
    reg: Registry, sock: socket.socket, tenant: str, lock: gevent.lock.RLock
) -> t.Generator[Agent, None, None]:
    agent = Agent(sock=sock, tenant=tenant, write_lock=lock)
    with reg.lock:
        reg.agents.setdefault(tenant, []).append(agent)
    try:
        yield agent
    finally:
        with reg.lock:
            lst = reg.agents.get(tenant, [])
            if agent in lst:
                lst.remove(agent)
            if not lst:
                reg.agents.pop(tenant, None)
                reg.rr_cursor.pop(tenant, None)

        agent.alive = False
        agent.sessions.clear()
        agent.dead.set()


def registry_acquire_agent(reg: Registry, tenant: str) -> Agent | None:
    """Round-robin pick of a live agent for the tenant."""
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


def agent_reader_loop(agent: Agent) -> None:
    try:
        while True:
            sid, ftype, payload = read_frame(agent.sock)
            sess = agent.sessions.get(sid)
            if ftype == FrameType.DATA:
                if sess is not None:
                    sess.inbox.put(payload)
            elif ftype == FrameType.CLOSE:
                agent.sessions.pop(sid, None)
                if sess is not None:
                    sess.inbox.put(EOF)
            elif ftype == FrameType.WINDOW_UPDATE:
                if sess is not None and len(payload) == WINDOW_UPDATE_STRUCT.size:
                    (inc,) = WINDOW_UPDATE_STRUCT.unpack(payload)
                    window_add(sess.window, inc)
    except (OSError, ssl.SSLError) as e:
        LOG.info("agent reader exit: %s", e)


def make_agent_handler(reg: Registry):
    def handle(sock: socket.socket, addr: tuple[str, int]) -> None:
        # By the time this runs, gevent has completed the TLS handshake and
        # verified the client cert against AGENT_CA. Identity = cert CN.
        tenant = peer_cert_cn(sock) if isinstance(sock, ssl.SSLSocket) else None
        if not tenant:
            LOG.warning("agent %s: no peer cert CN; rejecting", addr)
            return

        set_keepalive(sock)
        lock = gevent.lock.RLock()

        LOG.info("agent connected tenant=%r from %s", tenant, addr)
        with registry_new_agent(reg, sock, tenant, lock) as agent:
            agent_reader_loop(agent)
        LOG.info("agent disconnected tenant=%r", tenant)

    return handle


# ── SOCKS5 client handler ──────────────────────────────────────────────────────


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


def make_socks_handler(reg: Registry):
    def handle(client_sock: socket.socket, _addr: tuple[str, int]) -> None:
        tenant = socks_auth(client_sock)
        if tenant is None:
            return

        set_keepalive(client_sock)

        agent = registry_acquire_agent(reg, tenant)
        if agent is None:
            LOG.info("no agent for tenant=%r", tenant)
            return

        with agent_new_session(agent) as sess:
            LOG.info("opened sid=%d tenant=%r", sess.sid, tenant)

            def client_to_agent() -> None:
                try:
                    while agent.alive:
                        data = client_sock.recv(4096)
                        if not data:
                            return
                        window_take(sess.window, len(data))
                        write_frame(
                            agent.sock, agent.write_lock, sess.sid, FrameType.DATA, data
                        )
                except (OSError, ssl.SSLError):
                    return

            def agent_to_client() -> None:
                try:
                    while agent.alive:
                        data = sess.inbox.get()
                        if data is None:
                            return
                        client_sock.sendall(data)
                        inc = window_record(sess.window, len(data))
                        if inc:
                            write_frame(
                                agent.sock,
                                agent.write_lock,
                                sess.sid,
                                FrameType.WINDOW_UPDATE,
                                WINDOW_UPDATE_STRUCT.pack(inc),
                            )
                except (OSError, ssl.SSLError):
                    return

            g1 = gevent.spawn(client_to_agent)
            g2 = gevent.spawn(agent_to_client)
            try:
                gevent.wait([g1, g2, agent.dead], count=1)
            finally:
                gevent.killall([g1, g2], block=True)
                if agent.alive:
                    with contextlib.suppress(OSError, ssl.SSLError):
                        write_frame(
                            agent.sock, agent.write_lock, sess.sid, FrameType.CLOSE
                        )
                LOG.info("closed sid=%d", sess.sid)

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
    LOG.info("SOCKS on :5555 (plaintext), agent on :5556 (mTLS)")

    with socks_server, agent_server:
        socks_server.start()
        agent_server.start()
        gevent.wait()


if __name__ == "__main__":
    main()
