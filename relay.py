from gevent import monkey
monkey.patch_all()

import enum
import logging
import socket
import struct
import contextlib

import gevent
import gevent.lock
import gevent.event
import gevent.queue
import gevent.server

TOKEN_LEN = 4
USERNAME = "admin"
CONNECT_TIMEOUT = 10.0
AGENT_HANDSHAKE_TIMEOUT = 30.0
MAX_FRAME_PAYLOAD = 1 << 18

class FrameType(enum.IntEnum):
    DATA = 0x01
    CLOSE = 0x02
    WINDOW_UPDATE = 0x03

WINDOW_INITIAL = 256 * 1024  # per-session initial credit, both directions
WINDOW_UPDATE_STRUCT = struct.Struct("!I")  # payload: uint32 increment

FRAME_HEADER = struct.Struct("!IBI")  # sid, type, length

log = logging.getLogger("relay")


# ---------- framing ----------

def recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(f"short read: wanted {n}, got {len(buf)}")
        buf.extend(chunk)
    return bytes(buf)


def read_frame(sock: socket.socket) -> tuple[int, int, bytes]:
    sid, ftype, length = FRAME_HEADER.unpack(recv_exact(sock, FRAME_HEADER.size))
    if length > MAX_FRAME_PAYLOAD:
        raise ConnectionError(f"oversize frame: {length}")
    payload = recv_exact(sock, length) if length else b""
    return sid, ftype, payload


def write_frame(sock: socket.socket, lock: gevent.lock.RLock, sid: int, ftype: FrameType, payload: bytes=b"") -> None:
    """Serialize frame writes per agent connection.

    Unlike asyncio, gevent yields on every socket op, so two greenlets writing
    to the same socket can interleave header+payload bytes. The lock prevents
    that. Per agent, not global.
    """
    header = FRAME_HEADER.pack(sid, ftype, len(payload))
    with lock:
        sock.sendall(header + payload)


def set_keepalive(sock: socket.socket) -> None:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    with contextlib.suppress(OSError, AttributeError):
        # sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)


# ---------- agent registry ----------

class Session:
    """Per-session state on the relay side: inbound queue + flow-control credit."""
    def __init__(self, sid: int) -> None:
        self.sid = sid
        self.inbox: gevent.queue.Queue = gevent.queue.Queue()
        # relay→agent: bytes we may send before receiving WINDOW_UPDATE
        self.send_credit = WINDOW_INITIAL
        self.send_event = gevent.event.Event()
        self.send_event.set()
        # agent→relay: bytes consumed from inbox, used to decide when to send WINDOW_UPDATE
        self.recv_consumed = 0

    def take_send_credit(self, n: int) -> None:
        while self.send_credit < n:
            self.send_event.clear()
            if self.send_credit >= n:
                break
            self.send_event.wait()
        self.send_credit -= n

    def add_send_credit(self, n: int) -> None:
        self.send_credit += n
        self.send_event.set()

    def record_recv(self, n: int) -> int:
        """Track bytes consumed from inbox. Returns increment to advertise, or 0."""
        self.recv_consumed += n
        if self.recv_consumed >= WINDOW_INITIAL // 2:
            inc = self.recv_consumed
            self.recv_consumed = 0
            return inc
        return 0

class AgentContext:
    def __init__(self, sock: socket.socket, token: str):
        self.sock = sock
        self.token = token
        self.write_lock = gevent.lock.RLock()
        self.sessions: dict[int, Session] = {}
        self.alive = True
        self.dead = gevent.event.Event()
        self._next_sid = 0
        
    @contextlib.contextmanager
    def session(self):
        try:
            sid = self._next_sid
            self._next_sid = (self._next_sid + 1) & 0xFFFFFFFF
            sess = Session(sid)
            self.sessions[sid] = sess
            yield sess
        finally:
            self.sessions.pop(sid, None)
            # Wake any greenlet blocked on send credit or inbox.
            sess.send_event.set()
            sess.inbox.put(None)
    
    def __enter__(self):
        return self
    
    def __exit__(self, exc_type, exc, tb):
        self.alive = False
        for sess in self.sessions.values():
            sess.send_event.set()
            sess.inbox.put(None)
        self.sessions.clear()
        self.dead.set()


class Registry:
    def __init__(self) -> None:
        self._lock = gevent.lock.RLock()
        self._agents: dict[str, list[AgentContext]] = {}
        self._waiters: dict[str, list[gevent.event.Event]] = {}
        self._rr_cursor: dict[str, int] = {}

    def add(self, ctx: AgentContext) -> None:
        with self._lock:
            self._agents.setdefault(ctx.token, []).append(ctx)
            for ev in self._waiters.get(ctx.token, []):
                ev.set()

    def remove(self, ctx: AgentContext) -> None:
        with self._lock:
            lst = self._agents.get(ctx.token, [])
            if ctx in lst:
                lst.remove(ctx)
            if not lst:
                self._agents.pop(ctx.token, None)
                self._rr_cursor.pop(ctx.token, None)
                
    @contextlib.contextmanager
    def register(self, ctx):
        self.add(ctx)
        try:
            yield ctx
        finally:
            self.remove(ctx)

    def acquire(self, token: str, timeout: float) -> AgentContext | None:
        with self._lock:
            picked = self._pick_locked(token)
            if picked is not None:
                return picked
            ev = gevent.event.Event()
            self._waiters.setdefault(token, []).append(ev)

        try:
            if not ev.wait(timeout=timeout):
                return None
            with self._lock:
                return self._pick_locked(token)
        finally:
            with self._lock:
                lst = self._waiters.get(token, [])
                if ev in lst:
                    lst.remove(ev)
                if not lst:
                    self._waiters.pop(token, None)

    def _pick_locked(self, token: str) -> AgentContext | None:
        """Round-robin pick of a live agent. Caller holds self._lock."""
        agents = self._agents.get(token, [])
        live = [a for a in agents if a.alive]
        if not live:
            return None
        cursor = self._rr_cursor.get(token, 0)
        picked = live[cursor % len(live)]
        self._rr_cursor[token] = (cursor + 1) % len(live)
        return picked


# ---------- agent connection handler ----------

def agent_reader_loop(ctx: AgentContext) -> None:
    try:
        while True:
            sid, ftype, payload = read_frame(ctx.sock)
            sess = ctx.sessions.get(sid)
            if ftype == FrameType.DATA:
                if sess is not None:
                    sess.inbox.put(payload)
            elif ftype == FrameType.CLOSE:
                ctx.sessions.pop(sid, None)
                if sess is not None:
                    sess.inbox.put(None)
            elif ftype == FrameType.WINDOW_UPDATE:
                if sess is not None and len(payload) == WINDOW_UPDATE_STRUCT.size:
                    (inc,) = WINDOW_UPDATE_STRUCT.unpack(payload)
                    sess.add_send_credit(inc)
    except (ConnectionError, OSError) as e:
        log.info("agent reader exit: %s", e)


def make_agent_handler(registry: Registry):
    def handle(sock: socket.socket, _addr: tuple[str, int]):
        with sock:
            sock.settimeout(AGENT_HANDSHAKE_TIMEOUT)
            try:
                header = recv_exact(sock, 1 + TOKEN_LEN)
            except (ConnectionError, socket.timeout):
                return
            if header[0] != 0x42:
                return
            try:
                token = header[1:1 + TOKEN_LEN].decode("ascii")
            except UnicodeDecodeError:
                return
            try:
                sock.sendall(b"ready")
            except OSError:
                return
            sock.settimeout(None)
            set_keepalive(sock)

            ctx = AgentContext(sock, token)
            with ctx, registry.register(ctx):
                try:
                    log.info("agent registered token=%r", token)
                    agent_reader_loop(ctx)
                finally:
                    log.info("agent deregistered token=%r", token)
    return handle


# ---------- SOCKS5 client handler ----------

def socks_auth(sock: socket.socket) -> str | None:
    try:
        ver, nmethods = list(recv_exact(sock, 2))
        if ver != 0x05:
            return None
        methods = recv_exact(sock, nmethods)
    except ConnectionError:
        return None

    if 0x02 not in methods:
        sock.sendall(struct.pack("!BB", 0x05, 0xFF))
        return None
    sock.sendall(struct.pack("!BB", 0x05, 0x02))

    try:
        sub_ver, ulen = recv_exact(sock, 2)
        if sub_ver != 0x01:
            return None
        uname = recv_exact(sock, ulen).decode("utf-8", errors="replace")
        plen = recv_exact(sock, 1)[0]
        token = recv_exact(sock, plen).decode("utf-8", errors="replace")
    except ConnectionError:
        return None

    ok = uname == USERNAME
    sock.sendall(struct.pack("!BB", 0x01, 0x00 if ok else 0x01))
    return token if ok else None


def make_socks_handler(registry: Registry):
    def handle(client_sock: socket.socket, _addr: tuple[str, int]) -> None:
        with client_sock:
            token = socks_auth(client_sock)
            if token is None:
                return

            set_keepalive(client_sock)

            ctx = registry.acquire(token, CONNECT_TIMEOUT)
            if ctx is None:
                log.info("no agent for token=%r", token)
                return
            
            with ctx.session() as sess:
                log.info("opened sid=%d token=%r", sess.sid, token)

                def client_to_agent():
                    try:
                        while ctx.alive:
                            data = client_sock.recv(4096)
                            if not data:
                                return
                            sess.take_send_credit(len(data))
                            if not ctx.alive:
                                return
                            write_frame(ctx.sock, ctx.write_lock, sess.sid, FrameType.DATA, data)
                    except (ConnectionError, OSError):
                        return

                def agent_to_client():
                    try:
                        while True:
                            data = sess.inbox.get()
                            if data is None:
                                return
                            client_sock.sendall(data)
                            inc = sess.record_recv(len(data))
                            if inc:
                                write_frame(ctx.sock, ctx.write_lock, sess.sid,
                                            FrameType.WINDOW_UPDATE, WINDOW_UPDATE_STRUCT.pack(inc))
                    except (ConnectionError, OSError):
                        return

                g1 = gevent.spawn(client_to_agent)
                g2 = gevent.spawn(agent_to_client)
                try:
                    gevent.wait([g1, g2, ctx.dead], count=1)
                finally:
                    gevent.killall([g1, g2], block=True)
                    if ctx.alive:
                        with contextlib.suppress(ConnectionError, OSError):
                            write_frame(ctx.sock, ctx.write_lock, sess.sid, FrameType.CLOSE)
                    log.info("closed sid=%d", sess.sid)
    return handle


# ---------- main ----------

def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(message)s",
    )
    registry = Registry()

    socks_server = gevent.server.StreamServer(("0.0.0.0", 5555), make_socks_handler(registry))
    agent_server = gevent.server.StreamServer(("0.0.0.0", 5556), make_agent_handler(registry))
    log.info("SOCKS on :5555, agent on :5556")
    
    with socks_server, agent_server:
        socks_server.start()
        agent_server.start()
        gevent.wait()

if __name__ == "__main__":
    main()