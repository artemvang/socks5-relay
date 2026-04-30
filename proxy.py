import socket
import struct
import select
import threading
import random
import time
from socketserver import ThreadingTCPServer, BaseRequestHandler

TOKEN_LEN = 4
USERNAME = "admin"
CONNECT_TIMEOUT = 10.0
WAKEUP_INTERVAL = 30.0
MAX_FRAME_PAYLOAD = 1 << 20

FRAME_DATA, FRAME_CLOSE = 0x01, 0x02
FRAME_HEADER = struct.Struct("!IBI")  # sid, type, length


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(f"short read: wanted {n}, got {len(buf)}")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(sock):
    sid, ftype, length = FRAME_HEADER.unpack(recv_exact(sock, FRAME_HEADER.size))
    if length > MAX_FRAME_PAYLOAD:
        raise ConnectionError(f"oversize frame: {length}")
    return sid, ftype, recv_exact(sock, length) if length else (sid, ftype, b"")


def send_frame(sock, lock, sid, ftype, payload=b""):
    header = FRAME_HEADER.pack(sid, ftype, len(payload))
    with lock:
        sock.sendall(header + payload)


def set_keepalive(sock):
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
    except (OSError, AttributeError):
        pass


class Session:
    __slots__ = ("client_sock",)
    def __init__(self, client_sock):
        self.client_sock = client_sock


class AgentContext:
    def __init__(self, sock, token):
        self.sock = sock
        self.token = token
        self.write_lock = threading.Lock()
        self.sessions: dict[int, Session] = {}
        self.sessions_lock = threading.Lock()
        self._next_sid = 0
        self._sid_lock = threading.Lock()
        self.alive = True

    def alloc_sid(self):
        with self._sid_lock:
            sid = self._next_sid
            self._next_sid = (self._next_sid + 1) & 0xFFFFFFFF
            return sid

    def add(self, sid, sess):
        with self.sessions_lock:
            self.sessions[sid] = sess

    def pop(self, sid):
        with self.sessions_lock:
            return self.sessions.pop(sid, None)

    def get(self, sid):
        with self.sessions_lock:
            return self.sessions.get(sid)


_agents_cv = threading.Condition()
_agents: dict[str, list[AgentContext]] = {}


def register_agent(ctx):
    with _agents_cv:
        _agents.setdefault(ctx.token, []).append(ctx)
        _agents_cv.notify_all()


def unregister_agent(ctx):
    with _agents_cv:
        lst = _agents.get(ctx.token, [])
        if ctx in lst:
            lst.remove(ctx)
        if not lst:
            _agents.pop(ctx.token, None)


def acquire_agent(token, timeout):
    with _agents_cv:
        deadline = time.monotonic() + timeout
        while True:
            live = [a for a in _agents.get(token, []) if a.alive]
            if live:
                return random.choice(live)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            _agents_cv.wait(remaining)


class AgentHandler(BaseRequestHandler):
    def handle(self):
        self.request.settimeout(30)
        try:
            header = recv_exact(self.request, 1 + TOKEN_LEN)
        except (ConnectionError, socket.timeout) as e:
            print(f"agent: handshake failed: {e}")
            return
        if header[0] != 0x42:
            return
        try:
            token = header[1:1 + TOKEN_LEN].decode("ascii")
        except UnicodeDecodeError:
            return
        try:
            self.request.sendall(b"ready")
        except OSError:
            return

        self.request.settimeout(None)
        set_keepalive(self.request)
        ctx = AgentContext(self.request, token)
        register_agent(ctx)
        print(f"agent: registered token={token!r}")

        try:
            while True:
                sid, ftype, payload = recv_frame(ctx.sock)
                sess = ctx.get(sid)
                if ftype == FRAME_DATA:
                    if sess is None:
                        continue
                    try:
                        sess.client_sock.sendall(payload)
                    except OSError:
                        ctx.pop(sid)
                        try:
                            send_frame(ctx.sock, ctx.write_lock, sid, FRAME_CLOSE)
                        except OSError:
                            pass
                elif ftype == FRAME_CLOSE:
                    ctx.pop(sid)
                    if sess is not None:
                        try:
                            sess.client_sock.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
        except (ConnectionError, OSError) as e:
            print(f"agent: reader exit: {e}")
        finally:
            ctx.alive = False
            unregister_agent(ctx)
            with ctx.sessions_lock:
                victims = list(ctx.sessions.values())
                ctx.sessions.clear()
            for s in victims:
                try:
                    s.client_sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            print(f"agent: deregistered token={token!r}")


class Socks5ProxyHandler(BaseRequestHandler):
    def _auth(self):
        try:
            ver, nmethods = recv_exact(self.request, 2)
            if ver != 0x05:
                return None
            methods = recv_exact(self.request, nmethods)
        except ConnectionError:
            return None
        if 0x02 not in methods:
            self.request.sendall(struct.pack("!BB", 0x05, 0xFF))
            return None
        self.request.sendall(struct.pack("!BB", 0x05, 0x02))
        try:
            sub_ver, ulen = recv_exact(self.request, 2)
            if sub_ver != 0x01:
                return None
            uname = recv_exact(self.request, ulen).decode("utf-8", errors="replace")
            (plen,) = recv_exact(self.request, 1)
            token = recv_exact(self.request, plen).decode("utf-8", errors="replace")
        except ConnectionError:
            return None
        if uname != USERNAME:
            self.request.sendall(struct.pack("!BB", 0x01, 0x01))
            return None
        self.request.sendall(struct.pack("!BB", 0x01, 0x00))
        return token

    def handle(self):
        token = self._auth()
        if token is None:
            return

        ctx = acquire_agent(token, CONNECT_TIMEOUT)
        if ctx is None:
            print(f"proxy: no agent for token={token!r}")
            return

        set_keepalive(self.request)
        sid = ctx.alloc_sid()
        ctx.add(sid, Session(self.request))
        print(f"proxy: opened sid={sid} token={token!r}")

        try:
            while ctx.alive:
                r, _, _ = select.select([self.request], [], [], WAKEUP_INTERVAL)
                if not r:
                    continue  # periodic wakeup to re-check ctx.alive
                try:
                    data = self.request.recv(4096)
                except OSError:
                    break
                if not data:
                    break
                try:
                    send_frame(ctx.sock, ctx.write_lock, sid, FRAME_DATA, data)
                except OSError:
                    break
        finally:
            ctx.pop(sid)
            try:
                send_frame(ctx.sock, ctx.write_lock, sid, FRAME_CLOSE)
            except OSError:
                pass
            print(f"proxy: closed sid={sid}")


class ReusableServer(ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve(handler_cls, port):
    print(f"serving {handler_cls.__name__} on :{port}")
    with ReusableServer(("0.0.0.0", port), handler_cls) as srv:
        srv.serve_forever()


if __name__ == "__main__":
    threads = [
        threading.Thread(target=serve, args=(Socks5ProxyHandler, 5555), daemon=True),
        threading.Thread(target=serve, args=(AgentHandler, 5556), daemon=True),
    ]
    for t in threads:
        t.start()
    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        print("shutting down")