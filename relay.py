from gevent import monkey
monkey.patch_all()

import typing as t
import enum
import logging
import random
import socket
import struct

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
    try:
        # sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
    except (OSError, AttributeError):
        pass


# ---------- agent registry ----------

class AgentContext:
    def __init__(self, sock: socket.socket, token: str):
        self.sock = sock
        self.token = token
        self.write_lock = gevent.lock.RLock()
        self.inboxes: dict[int, gevent.queue.Queue] = {}
        self.inboxes_lock = gevent.lock.RLock()
        # relay→agent: bytes relay is allowed to send before receiving WINDOW_UPDATE
        self._send_credits: dict[int, int] = {}
        self._send_events: dict[int, gevent.event.Event] = {}
        # agent→relay: bytes consumed from inbox, used to decide when to send WINDOW_UPDATE
        self._recv_consumed: dict[int, int] = {}
        self._next_sid = 0
        self._sid_lock = gevent.lock.RLock()
        self.alive = True
        self.dead = gevent.event.Event()

    def alloc_sid(self) -> int:
        with self._sid_lock:
            sid = self._next_sid
            self._next_sid = (self._next_sid + 1) & 0xFFFFFFFF
            return sid

    def attach(self, sid: int, inbox: gevent.queue.Queue) -> None:
        with self.inboxes_lock:
            self.inboxes[sid] = inbox
            self._send_credits[sid] = WINDOW_INITIAL
            ev = gevent.event.Event()
            ev.set()
            self._send_events[sid] = ev
            self._recv_consumed[sid] = 0

    def detach(self, sid: int) -> gevent.queue.Queue | None:
        with self.inboxes_lock:
            self._send_credits.pop(sid, None)
            ev = self._send_events.pop(sid, None)
            if ev is not None:
                ev.set()  # unblock any take_send_credit waiting on this sid
            self._recv_consumed.pop(sid, None)
            return self.inboxes.pop(sid, None)

    def take_send_credit(self, sid: int, n: int) -> None:
        """Block until relay→agent credit covers n bytes, then consume it."""
        while True:
            with self.inboxes_lock:
                credit = self._send_credits.get(sid)
                if credit is None or credit >= n:
                    if credit is not None:
                        self._send_credits[sid] -= n
                    return
                ev = self._send_events[sid]
                ev.clear()
            ev.wait()

    def add_send_credit(self, sid: int, increment: int) -> None:
        with self.inboxes_lock:
            if sid in self._send_credits:
                self._send_credits[sid] += increment
                self._send_events[sid].set()

    def record_recv(self, sid: int, n: int) -> int:
        """Track bytes consumed from inbox (agent→relay). Returns increment to advertise, or 0."""
        with self.inboxes_lock:
            if sid not in self._recv_consumed:
                return 0
            self._recv_consumed[sid] += n
            if self._recv_consumed[sid] >= WINDOW_INITIAL // 2:
                inc = self._recv_consumed[sid]
                self._recv_consumed[sid] = 0
                return inc
            return 0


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
            if ftype == FrameType.DATA:
                with ctx.inboxes_lock:
                    inbox = ctx.inboxes.get(sid)
                if inbox is not None:
                    inbox.put(payload)
            elif ftype == FrameType.CLOSE:
                inbox = ctx.detach(sid)
                if inbox is not None:
                    inbox.put(None)
            elif ftype == FrameType.WINDOW_UPDATE:
                if len(payload) == WINDOW_UPDATE_STRUCT.size:
                    (increment,) = WINDOW_UPDATE_STRUCT.unpack(payload)
                    ctx.add_send_credit(sid, increment)
    except (ConnectionError, OSError) as e:
        log.info("agent reader exit: %s", e)
    finally:
        ctx.alive = False
        with ctx.inboxes_lock:
            victims = list(ctx.inboxes.values())
            ctx.inboxes.clear()
        for inbox in victims:
            inbox.put(None)
        ctx.dead.set()


def make_agent_handler(registry: Registry):
    def handle(sock: socket.socket, _addr: tuple[str, int]):
        try:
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
            registry.add(ctx)
            log.info("agent registered token=%r", token)
            try:
                agent_reader_loop(ctx)
            finally:
                registry.remove(ctx)
                log.info("agent deregistered token=%r", token)
        finally:
            try:
                sock.close()
            except OSError:
                pass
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
        try:
            token = socks_auth(client_sock)
            if token is None:
                return

            set_keepalive(client_sock)

            ctx = registry.acquire(token, CONNECT_TIMEOUT)
            if ctx is None:
                log.info("no agent for token=%r", token)
                return

            sid = ctx.alloc_sid()
            inbox = gevent.queue.Queue(maxsize=64)
            ctx.attach(sid, inbox)
            log.info("opened sid=%d token=%r", sid, token)

            done = gevent.event.Event()

            def client_to_agent():
                try:
                    while ctx.alive:
                        data = client_sock.recv(4096)
                        if not data:
                            return
                        ctx.take_send_credit(sid, len(data))
                        if not ctx.alive:
                            return
                        write_frame(ctx.sock, ctx.write_lock, sid, FrameType.DATA, data)
                except (ConnectionError, OSError):
                    return
                finally:
                    done.set()

            def agent_to_client():
                try:
                    while True:
                        data = inbox.get()
                        if data is None:
                            return
                        client_sock.sendall(data)
                        inc = ctx.record_recv(sid, len(data))
                        if inc:
                            write_frame(ctx.sock, ctx.write_lock, sid,
                                        FrameType.WINDOW_UPDATE, WINDOW_UPDATE_STRUCT.pack(inc))
                except (ConnectionError, OSError):
                    return
                finally:
                    done.set()

            g1 = gevent.spawn(client_to_agent)
            g2 = gevent.spawn(agent_to_client)

            # Wake up if the agent dies, even if neither greenlet has noticed
            def watch_agent():
                ctx.dead.wait()
                done.set()
            g3 = gevent.spawn(watch_agent)

            try:
                done.wait()
            finally:
                gevent.killall([g1, g2, g3], block=True)
                ctx.detach(sid)
                if ctx.alive:
                    try:
                        write_frame(ctx.sock, ctx.write_lock, sid, FrameType.CLOSE)
                    except (ConnectionError, OSError):
                        pass
                log.info("closed sid=%d", sid)
        finally:
            try:
                client_sock.close()
            except OSError:
                pass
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

    socks_server.start()
    agent_server.start()
    try:
        gevent.wait()
    except KeyboardInterrupt:
        socks_server.stop()
        agent_server.stop()


if __name__ == "__main__":
    main()