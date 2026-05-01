from gevent import monkey

monkey.patch_all()

import typing as t
import contextlib
import enum
import logging
import socket
import struct
import dataclasses

import gevent
import gevent.event
import gevent.lock
import gevent.queue
import gevent.server

TOKEN_LEN = 4
USERNAME = "admin"
CONNECT_TIMEOUT = 10.0
AGENT_HANDSHAKE_TIMEOUT = 30.0
MAX_FRAME_PAYLOAD = 1024 * 64
WINDOW_INITIAL = 256 * 1024
EOF = None


class FrameType(enum.IntEnum):
    DATA = 0x01
    CLOSE = 0x02
    WINDOW_UPDATE = 0x03


FRAME_HEADER = struct.Struct("!IBI")
WINDOW_UPDATE_STRUCT = struct.Struct("!I")

LOG = logging.getLogger("relay")


# ── data classes ───────────────────────────────────────────────────────────────
# Pure data containers — no business logic. All behaviour lives in functions below.


@dataclasses.dataclass(slots=True)
class Session:
    sid: int
    inbox: gevent.queue.Queue = dataclasses.field(default_factory=gevent.queue.Queue)
    send_credit: int = WINDOW_INITIAL
    send_event: gevent.event.Event = dataclasses.field(
        default_factory=gevent.event.Event
    )
    recv_consumed: int = 0

    def __post_init__(self) -> None:
        self.send_event.set()


@dataclasses.dataclass(slots=True)
class Agent:
    sock: socket.socket
    token: str
    write_lock: gevent.lock.RLock = dataclasses.field(default_factory=gevent.lock.RLock)
    sessions: dict[int, Session] = dataclasses.field(default_factory=dict)
    alive: bool = True
    dead: gevent.event.Event = dataclasses.field(default_factory=gevent.event.Event)
    next_sid: int = 0


@dataclasses.dataclass(slots=True)
class Registry:
    lock: gevent.lock.RLock = dataclasses.field(default_factory=gevent.lock.RLock)
    agents: dict[str, list[Agent]] = dataclasses.field(default_factory=dict)
    waiters: dict[str, list[gevent.event.Event]] = dataclasses.field(
        default_factory=dict
    )
    rr_cursor: dict[str, int] = dataclasses.field(default_factory=dict)


# ── framing ────────────────────────────────────────────────────────────────────


def recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = []
    received = 0
    while received < n:
        chunk = sock.recv(n - received)
        if not chunk:
            raise ConnectionError(f"short read: wanted {n}, got {received}")
        chunks.append(chunk)
        received += len(chunk)
    return b"".join(chunks)


def read_frame(sock: socket.socket) -> tuple[int, int, bytes]:
    sid, ftype, length = FRAME_HEADER.unpack(recv_exact(sock, FRAME_HEADER.size))
    if length > MAX_FRAME_PAYLOAD:
        raise ConnectionError(f"oversize frame: {length}")
    payload = recv_exact(sock, length) if length else b""
    return sid, ftype, payload


def write_frame(
    sock: socket.socket,
    lock: gevent.lock.RLock,
    sid: int,
    ftype: FrameType,
    payload: bytes = b"",
) -> None:
    header = FRAME_HEADER.pack(sid, ftype, len(payload))
    with lock:
        sock.sendall(header + payload)


def set_keepalive(sock: socket.socket) -> None:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    with contextlib.suppress(OSError, AttributeError):
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)


# ── session operations ─────────────────────────────────────────────────────────


def session_take_credit(sess: Session, n: int) -> None:
    while sess.send_credit < n:
        sess.send_event.clear()
        if sess.send_credit >= n:
            break
        sess.send_event.wait()
    sess.send_credit -= n


def session_add_credit(sess: Session, n: int) -> None:
    sess.send_credit += n
    sess.send_event.set()


def session_record_recv(sess: Session, n: int) -> int:
    sess.recv_consumed += n
    if sess.recv_consumed >= WINDOW_INITIAL // 2:
        inc = sess.recv_consumed
        sess.recv_consumed = 0
        return inc
    return 0


def session_wake(sess: Session) -> None:
    sess.send_event.set()
    sess.inbox.put(EOF)


# ── agent operations ───────────────────────────────────────────────────────────


@contextlib.contextmanager
def agent_session(agent: Agent) -> t.Generator[Session, None, None]:
    sid = agent.next_sid
    agent.next_sid = (sid + 1) & 0xFFFFFFFF
    sess = Session(sid=sid)
    agent.sessions[sid] = sess
    try:
        yield sess
    finally:
        agent.sessions.pop(sid, None)
        session_wake(sess)


def agent_close(agent: Agent) -> None:
    agent.alive = False
    for sess in agent.sessions.values():
        session_wake(sess)
    agent.sessions.clear()
    agent.dead.set()


# ── registry operations ────────────────────────────────────────────────────────


@contextlib.contextmanager
def registry_register(reg: Registry, agent: Agent) -> t.Generator[Agent, None, None]:
    with reg.lock:
        reg.agents.setdefault(agent.token, []).append(agent)
        for ev in reg.waiters.get(agent.token, []):
            ev.set()
    try:
        yield agent
    finally:
        with reg.lock:
            lst = reg.agents.get(agent.token, [])
            if agent in lst:
                lst.remove(agent)
            if not lst:
                reg.agents.pop(agent.token, None)
                reg.rr_cursor.pop(agent.token, None)


def _registry_pick(reg: Registry, token: str) -> Agent | None:
    """Round-robin pick of a live agent. Caller holds reg.lock."""
    agents = reg.agents.get(token, [])
    live = [a for a in agents if a.alive]
    if not live:
        return None
    cursor = reg.rr_cursor.get(token, 0)
    picked = live[cursor % len(live)]
    reg.rr_cursor[token] = (cursor + 1) % len(live)
    return picked


def registry_acquire(reg: Registry, token: str, timeout: float) -> Agent | None:
    with reg.lock:
        picked = _registry_pick(reg, token)
        if picked is not None:
            return picked
        ev = gevent.event.Event()
        reg.waiters.setdefault(token, []).append(ev)

    try:
        if not ev.wait(timeout=timeout):
            return None
        with reg.lock:
            return _registry_pick(reg, token)
    finally:
        with reg.lock:
            lst = reg.waiters.get(token, [])
            if ev in lst:
                lst.remove(ev)
            if not lst:
                reg.waiters.pop(token, None)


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
                    session_add_credit(sess, inc)
    except OSError as e:
        LOG.info("agent reader exit: %s", e)


def make_agent_handler(reg: Registry):
    def handle(sock: socket.socket, _addr: tuple[str, int]) -> None:
        sock.settimeout(AGENT_HANDSHAKE_TIMEOUT)
        try:
            header = recv_exact(sock, 1 + TOKEN_LEN)
        except (ConnectionError, socket.timeout):
            return
        if header[0] != 0x42:
            return
        try:
            token = header[1 : 1 + TOKEN_LEN].decode("ascii")
        except UnicodeDecodeError:
            return
        try:
            sock.sendall(b"ready")
        except OSError:
            return
        sock.settimeout(None)
        set_keepalive(sock)

        agent = Agent(sock=sock, token=token)
        with registry_register(reg, agent):
            try:
                LOG.info("agent registered token=%r", token)
                agent_reader_loop(agent)
            finally:
                agent_close(agent)
                LOG.info("agent deregistered token=%r", token)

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
        token = recv_exact(sock, plen).decode("utf-8", errors="replace")
    except OSError:
        return None

    ok = uname == USERNAME
    sock.sendall(b"\x01\x00" if ok else b"\x01\x01")
    return token if ok else None


def make_socks_handler(reg: Registry):
    def handle(client_sock: socket.socket, _addr: tuple[str, int]) -> None:
        token = socks_auth(client_sock)
        if token is None:
            return

        set_keepalive(client_sock)

        agent = registry_acquire(reg, token, CONNECT_TIMEOUT)
        if agent is None:
            LOG.info("no agent for token=%r", token)
            return

        with agent_session(agent) as sess:
            LOG.info("opened sid=%d token=%r", sess.sid, token)

            def client_to_agent() -> None:
                try:
                    while agent.alive:
                        data = client_sock.recv(4096)
                        if not data:
                            return
                        session_take_credit(sess, len(data))
                        if not agent.alive:
                            return
                        write_frame(
                            agent.sock, agent.write_lock, sess.sid, FrameType.DATA, data
                        )
                except OSError:
                    return

            def agent_to_client() -> None:
                try:
                    while True:
                        data = sess.inbox.get()
                        if data is None:
                            return
                        client_sock.sendall(data)
                        inc = session_record_recv(sess, len(data))
                        if inc:
                            write_frame(
                                agent.sock,
                                agent.write_lock,
                                sess.sid,
                                FrameType.WINDOW_UPDATE,
                                WINDOW_UPDATE_STRUCT.pack(inc),
                            )
                except OSError:
                    return

            g1 = gevent.spawn(client_to_agent)
            g2 = gevent.spawn(agent_to_client)
            try:
                gevent.wait([g1, g2, agent.dead], count=1)
            finally:
                gevent.killall([g1, g2], block=True)
                if agent.alive:
                    with contextlib.suppress(OSError):
                        write_frame(
                            agent.sock, agent.write_lock, sess.sid, FrameType.CLOSE
                        )
                LOG.info("closed sid=%d", sess.sid)

    return handle


# ── main ───────────────────────────────────────────────────────────────────────


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    reg = Registry()

    socks_server = gevent.server.StreamServer(
        ("0.0.0.0", 5555), make_socks_handler(reg)
    )
    agent_server = gevent.server.StreamServer(
        ("0.0.0.0", 5556), make_agent_handler(reg)
    )
    LOG.info("SOCKS on :5555, agent on :5556")

    with socks_server, agent_server:
        socks_server.start()
        agent_server.start()
        gevent.wait()


if __name__ == "__main__":
    main()
