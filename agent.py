from gevent import monkey
monkey.patch_all()

import enum
import logging
import random
import socket
import struct
import contextlib

import gevent
import gevent.event
import gevent.lock
import gevent.queue

TOKEN_LEN = 4
TOKEN = "1234"
RELAY_HOST = "localhost"
RELAY_PORT = 5556
CONNECT_TIMEOUT = 30.0
MAX_FRAME_PAYLOAD = 1 << 18
POOL_SIZE = 4
MAX_BACKOFF = 30.0

class FrameType(enum.IntEnum):
    DATA = 0x01
    CLOSE = 0x02
    WINDOW_UPDATE = 0x03

WINDOW_INITIAL = 256 * 1024
WINDOW_UPDATE_STRUCT = struct.Struct("!I")

FRAME_HEADER = struct.Struct("!IBI")
HANDSHAKE = struct.Struct(f"!B{TOKEN_LEN}s")

log = logging.getLogger("agent")


def recv_exact(sock: socket.socket, n: int) -> bytes:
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
    return sid, ftype, (recv_exact(sock, length) if length else b"")


def write_frame(sock: socket.socket, lock: gevent.lock.RLock, sid: int, ftype: FrameType, payload: bytes=b"") -> None:
    header = FRAME_HEADER.pack(sid, ftype, len(payload))
    with lock:
        sock.sendall(header + payload)


def set_keepalive(sock: socket.socket):
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    with contextlib.suppress(OSError, AttributeError):
        # sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)


def socks_reply(code: int) -> bytes:
    return struct.pack("!BBBBIH", 0x05, code, 0x00, 0x01, 0, 0)


class Session:
    """Per-session inbound buffer plus parsing helpers.

    The demuxer feeds bytes via put_data() / put_eof(); session code reads them
    via _read() / _read_exact(). EOF is a None sentinel in the queue.
    """
    def __init__(self, sid: int, relay_sock: socket.socket, write_lock: gevent.lock.RLock):
        self.sid = sid
        self.relay_sock = relay_sock
        self.write_lock = write_lock
        self._queue: gevent.queue.Queue = gevent.queue.Queue()
        self._buf = bytearray()
        self._eof = False
        # agent→relay: bytes agent is allowed to send before receiving WINDOW_UPDATE
        self._send_credit = WINDOW_INITIAL
        self._send_credit_event = gevent.event.Event()
        self._send_credit_event.set()
        # relay→agent: bytes consumed from queue, used to decide when to send WINDOW_UPDATE
        self._recv_consumed = 0

    def put_data(self, data: bytes) -> None:
        self._queue.put(data)

    def put_eof(self) -> None:
        self._queue.put(None)

    def take_send_credit(self, n: int) -> None:
        """Block until agent→relay credit covers n bytes, then consume it."""
        while self._send_credit < n:
            self._send_credit_event.clear()
            if self._send_credit >= n:
                break
            self._send_credit_event.wait()
        self._send_credit -= n

    def add_send_credit(self, increment: int) -> None:
        self._send_credit += increment
        self._send_credit_event.set()

    def record_recv(self, n: int) -> int:
        """Track bytes consumed from queue (relay→agent). Returns increment to advertise, or 0."""
        self._recv_consumed += n
        if self._recv_consumed >= WINDOW_INITIAL // 2:
            inc = self._recv_consumed
            self._recv_consumed = 0
            return inc
        return 0

    def _pull(self) -> bool:
        if self._eof:
            return False
        chunk = self._queue.get()
        if chunk is None:
            self._eof = True
            return False
        self._buf.extend(chunk)
        return True

    def read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            if not self._pull():
                raise ConnectionError(f"session EOF; wanted {n}, have {len(self._buf)}")
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def read_some(self, max_bytes: int=4096) -> bytes:
        if not self._buf:
            if not self._pull():
                return b""
        n = min(max_bytes, len(self._buf))
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out


def parse_connect(session: Session) -> tuple[tuple[str, int] | None, int]:
    head = session.read_exact(4)
    ver, cmd, _, atyp = head
    if ver != 0x05 or cmd != 0x01:
        return None, 0x07

    if atyp == 0x01:
        addr = socket.inet_ntop(socket.AF_INET, session.read_exact(4))
    elif atyp == 0x03:
        dlen = session.read_exact(1)[0]
        addr = session.read_exact(dlen).decode("utf-8")
    elif atyp == 0x04:
        addr = socket.inet_ntop(socket.AF_INET6, session.read_exact(16))
    else:
        return None, 0x08

    port = struct.unpack("!H", session.read_exact(2))[0]
    return (addr, port), 0x00


def session_handler(session: Session) -> None:
    remote = None
    try:
        try:
            target, status = parse_connect(session)
        except ConnectionError:
            return
        if target is None:
            write_frame(session.relay_sock, session.write_lock, session.sid, FrameType.DATA, socks_reply(status))
            return
        
        addr, port = target
        log.info("sid=%d CONNECT %s:%d", session.sid, addr, port)

        try:
            remote = socket.create_connection((addr, port), timeout=CONNECT_TIMEOUT)
            remote.settimeout(None)
            set_keepalive(remote)
        except (OSError, socket.timeout) as e:
            log.info("sid=%d connect failed: %s", session.sid, e)
            write_frame(session.relay_sock, session.write_lock, session.sid, FrameType.DATA, socks_reply(0x05))
            return

        write_frame(session.relay_sock, session.write_lock, session.sid, FrameType.DATA, socks_reply(0x00))

        def session_to_remote():
            try:
                while True:
                    data = session.read_some(4096)
                    if not data:
                        return
                    remote.sendall(data)
                    inc = session.record_recv(len(data))
                    if inc:
                        write_frame(session.relay_sock, session.write_lock, session.sid,
                                    FrameType.WINDOW_UPDATE, WINDOW_UPDATE_STRUCT.pack(inc))
            except (ConnectionError, OSError):
                return

        def remote_to_session():
            try:
                while True:
                    data = remote.recv(4096)
                    if not data:
                        return
                    session.take_send_credit(len(data))
                    write_frame(session.relay_sock, session.write_lock, session.sid, FrameType.DATA, data)
            except (ConnectionError, OSError):
                return

        g1 = gevent.spawn(session_to_remote)
        g2 = gevent.spawn(remote_to_session)
        try:
            gevent.wait([g1, g2], count=1)
        finally:
            gevent.killall([g1, g2], block=True)
    except Exception as e:
        log.info("sid=%d error: %s", session.sid, e)
    finally:
        if remote is not None:
            with contextlib.suppress(OSError, ConnectionError):
                remote.close()
                write_frame(session.relay_sock, session.write_lock, session.sid, FrameType.CLOSE)


def run_one_connection(slot_id: int) -> None:
    """One connection's lifecycle: connect, handshake, demux until death."""
    with socket.create_connection((RELAY_HOST, RELAY_PORT)) as relay:
        set_keepalive(relay)
        relay.sendall(HANDSHAKE.pack(0x42, TOKEN.encode("ascii")))
        if recv_exact(relay, 5) != b"ready":
            raise RuntimeError("bad handshake")
        log.info("slot=%d connected", slot_id)

        write_lock = gevent.lock.RLock()
        # TODO: Make it as a class with method acquire, which creates new session or returns existing
        sessions: dict[int, tuple[Session, gevent.Greenlet]] = {}

        try:
            while True:
                sid, ftype, payload = read_frame(relay)
                if ftype == FrameType.DATA:
                    entry = sessions.get(sid)
                    if entry is None:
                        sess = Session(sid, relay, write_lock)
                        g = gevent.spawn(session_handler, sess)
                        g.link(lambda _gl, s=sid: sessions.pop(s, None))
                        sessions[sid] = (sess, g)
                    else:
                        sess = entry[0]
                    sess.put_data(payload)
                elif ftype == FrameType.CLOSE:
                    entry = sessions.pop(sid, None)
                    if entry is not None:
                        entry[0].put_eof()
                elif ftype == FrameType.WINDOW_UPDATE:
                    if len(payload) == WINDOW_UPDATE_STRUCT.size:
                        entry = sessions.get(sid)
                        if entry is not None:
                            (increment,) = WINDOW_UPDATE_STRUCT.unpack(payload)
                            entry[0].add_send_credit(increment)
        finally:
            pending = list(sessions.values())
            for sess, g in pending:
                sess.put_eof()
                g.kill(block=False)
            gevent.joinall([g for _, g in pending], timeout=5)
            log.info("slot=%d closed", slot_id)


def slot_supervisor(slot_id: int, stop: gevent.event.Event) -> None:
    """Keep one pool slot connected. Reconnect with backoff on failure."""
    backoff = 1.0
    # Stagger initial connects so all slots don't hit the relay at once
    gevent.sleep(random.uniform(0, 0.5) * slot_id)

    while not stop.is_set():
        try:
            run_one_connection(slot_id)
            backoff = 1.0
        except (ConnectionError, OSError, RuntimeError) as e:
            sleep_s = backoff * random.uniform(0.5, 1.5)
            log.info("slot=%d %s; reconnecting in %.1fs", slot_id, e, sleep_s)
            if stop.wait(timeout=sleep_s):
                return
            backoff = min(backoff * 2, MAX_BACKOFF)
        except Exception:
            log.exception("slot=%d unexpected error", slot_id)
            if stop.wait(timeout=5.0):
                return


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(message)s",
    )
    assert len(TOKEN.encode("ascii")) == TOKEN_LEN, \
        f"TOKEN must be exactly {TOKEN_LEN} bytes"

    stop = gevent.event.Event()
    supervisors = [
        gevent.spawn(slot_supervisor, i, stop) for i in range(POOL_SIZE)
    ]
    log.info("pool size=%d token=%r", POOL_SIZE, TOKEN)

    try:
        gevent.joinall(supervisors)
    except KeyboardInterrupt:
        log.info("shutting down")
        stop.set()
        gevent.joinall(supervisors, timeout=10)


if __name__ == "__main__":
    main()