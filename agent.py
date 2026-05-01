from gevent import monkey

monkey.patch_all()

import typing as t
import contextlib
import enum
import logging
import random
import socket
import struct
import dataclasses

import gevent
import gevent.event
import gevent.lock
import gevent.queue

TOKEN_LEN = 4
TOKEN = "1234"
RELAY_HOST = "localhost"
RELAY_PORT = 5556
CONNECT_TIMEOUT = 30.0
MAX_FRAME_PAYLOAD = 1024 * 64
POOL_SIZE = 8
MAX_BACKOFF = 30.0
WINDOW_INITIAL = 256 * 1024
EOF = None


class FrameType(enum.IntEnum):
    SYN = 0x42
    ACK = 0x43
    DATA = 0x01
    CLOSE = 0x02
    WINDOW_UPDATE = 0x03


WINDOW_UPDATE_STRUCT = struct.Struct("!I")
FRAME_HEADER = struct.Struct("!IBI")
HANDSHAKE = struct.Struct(f"!B{TOKEN_LEN}s")

LOG = logging.getLogger("agent")


# ── data classes ───────────────────────────────────────────────────────────────
# Pure data containers — no business logic. All behaviour lives in functions below.


@dataclasses.dataclass(slots=True)
class Session:
    sid: int
    relay_sock: socket.socket
    write_lock: gevent.lock.RLock
    queue: gevent.queue.Queue = dataclasses.field(default_factory=gevent.queue.Queue)
    buf: bytearray = dataclasses.field(default_factory=bytearray)
    eof: bool = False
    send_credit: int = WINDOW_INITIAL
    send_credit_event: gevent.event.Event = dataclasses.field(
        default_factory=gevent.event.Event
    )
    recv_consumed: int = 0

    def __post_init__(self) -> None:
        self.send_credit_event.set()


@dataclasses.dataclass(slots=True)
class Connection:
    slot_id: int
    sock: socket.socket
    write_lock: gevent.lock.RLock
    sessions: dict[int, tuple[Session, gevent.Greenlet]] = dataclasses.field(
        default_factory=dict
    )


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
    return sid, ftype, (recv_exact(sock, length) if length else b"")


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


def socks_reply(code: int) -> bytes:
    return struct.pack("!BBBBIH", 0x05, code, 0x00, 0x01, 0, 0)


# ── session operations ─────────────────────────────────────────────────────────


def session_take_credit(sess: Session, n: int) -> None:
    while sess.send_credit < n:
        sess.send_credit_event.clear()
        if sess.send_credit >= n:
            break
        sess.send_credit_event.wait()
    sess.send_credit -= n


def session_add_credit(sess: Session, increment: int) -> None:
    sess.send_credit += increment
    sess.send_credit_event.set()


def session_record_recv(sess: Session, n: int) -> int:
    sess.recv_consumed += n
    if sess.recv_consumed >= WINDOW_INITIAL // 2:
        inc = sess.recv_consumed
        sess.recv_consumed = 0
        return inc
    return 0


def _session_pull(sess: Session) -> bool:
    if sess.eof:
        return False
    chunk = sess.queue.get()
    if chunk is None:
        sess.eof = True
        return False
    sess.buf.extend(chunk)
    return True


def session_read_exact(sess: Session, n: int) -> bytes:
    while len(sess.buf) < n:
        if not _session_pull(sess):
            raise ConnectionError(f"session EOF; wanted {n}, have {len(sess.buf)}")
    out = bytes(sess.buf[:n])
    del sess.buf[:n]
    return out


def session_read_some(sess: Session, max_bytes: int = 4096) -> bytes:
    if not sess.buf:
        if not _session_pull(sess):
            return b""
    n = min(max_bytes, len(sess.buf))
    out = bytes(sess.buf[:n])
    del sess.buf[:n]
    return out


# ── connection operations ──────────────────────────────────────────────────────


@contextlib.contextmanager
def connection_new(
    slot_id: int, sock: socket.socket, lock: gevent.lock.RLock
) -> t.Generator[Connection, None, None]:
    conn = Connection(slot_id=slot_id, sock=sock, write_lock=lock)
    try:
        yield conn
    finally:
        pending = list(conn.sessions.values())
        for sess, g in pending:
            sess.queue.put(EOF)
            g.kill(block=False)
        gevent.joinall([g for _, g in pending], timeout=5)


def connection_acquire_session(conn: Connection, sid: int) -> Session:
    """Return existing session for sid, or spawn a new one."""
    entry = conn.sessions.get(sid)
    if entry is not None:
        return entry[0]
    sess = Session(sid=sid, relay_sock=conn.sock, write_lock=conn.write_lock)
    g = gevent.spawn(session_handler, sess)
    g.link(lambda _gl, s=sid: conn.sessions.pop(s, None))
    conn.sessions[sid] = (sess, g)
    return sess


def connection_close_session(conn: Connection, sid: int) -> None:
    entry = conn.sessions.pop(sid, None)
    if entry is not None:
        entry[0].queue.put(EOF)


# ── SOCKS5 parsing ─────────────────────────────────────────────────────────────


def parse_connect(sess: Session) -> tuple[tuple[str, int] | None, int]:
    ver, cmd, _, atyp = session_read_exact(sess, 4)
    if ver != 0x05 or cmd != 0x01:
        return None, 0x07

    if atyp == 0x01:
        addr = socket.inet_ntop(socket.AF_INET, session_read_exact(sess, 4))
    elif atyp == 0x03:
        dlen = session_read_exact(sess, 1)[0]
        addr = session_read_exact(sess, dlen).decode("utf-8")
    elif atyp == 0x04:
        addr = socket.inet_ntop(socket.AF_INET6, session_read_exact(sess, 16))
    else:
        return None, 0x08

    port = struct.unpack("!H", session_read_exact(sess, 2))[0]
    return (addr, port), 0x00


# ── session handler ────────────────────────────────────────────────────────────


def session_handler(sess: Session) -> None:
    remote = None
    try:
        try:
            target, status = parse_connect(sess)
        except ConnectionError:
            return
        if target is None:
            write_frame(
                sess.relay_sock,
                sess.write_lock,
                sess.sid,
                FrameType.DATA,
                socks_reply(status),
            )
            return

        addr, port = target
        LOG.info("sid=%d CONNECT %s:%d", sess.sid, addr, port)

        try:
            remote = socket.create_connection((addr, port), timeout=CONNECT_TIMEOUT)
            remote.settimeout(None)
            set_keepalive(remote)
        except (OSError, socket.timeout) as e:
            LOG.info("sid=%d connect failed: %s", sess.sid, e)
            write_frame(
                sess.relay_sock,
                sess.write_lock,
                sess.sid,
                FrameType.DATA,
                socks_reply(0x05),
            )
            return

        write_frame(
            sess.relay_sock,
            sess.write_lock,
            sess.sid,
            FrameType.DATA,
            socks_reply(0x00),
        )

        def session_to_remote() -> None:
            try:
                while True:
                    data = session_read_some(sess, 4096)
                    if not data:
                        return
                    remote.sendall(data)
                    inc = session_record_recv(sess, len(data))
                    if inc:
                        write_frame(
                            sess.relay_sock,
                            sess.write_lock,
                            sess.sid,
                            FrameType.WINDOW_UPDATE,
                            WINDOW_UPDATE_STRUCT.pack(inc),
                        )
            except OSError:
                return

        def remote_to_session() -> None:
            try:
                while True:
                    data = remote.recv(4096)
                    if not data:
                        return
                    session_take_credit(sess, len(data))
                    write_frame(
                        sess.relay_sock, sess.write_lock, sess.sid, FrameType.DATA, data
                    )
            except OSError:
                return

        g1 = gevent.spawn(session_to_remote)
        g2 = gevent.spawn(remote_to_session)
        try:
            gevent.wait([g1, g2], count=1)
        finally:
            gevent.killall([g1, g2], block=True)
    except Exception as e:
        LOG.info("sid=%d error: %s", sess.sid, e)
    finally:
        if remote is not None:
            with contextlib.suppress(OSError):
                remote.close()
                write_frame(sess.relay_sock, sess.write_lock, sess.sid, FrameType.CLOSE)


# ── connection lifecycle ───────────────────────────────────────────────────────


def run_one_connection(slot_id: int) -> None:
    with socket.create_connection((RELAY_HOST, RELAY_PORT)) as sock:
        lock = gevent.lock.RLock()
        set_keepalive(sock)

        write_frame(sock, lock, 0, FrameType.SYN, TOKEN.encode("ascii"))
        _, ftype, _ = read_frame(sock)
        if ftype != FrameType.ACK:
            raise RuntimeError("bad handshake")
        LOG.info("slot=%d connected", slot_id)

        with connection_new(slot_id, sock, lock) as conn:
            while True:
                sid, ftype, payload = read_frame(sock)
                if ftype == FrameType.DATA:
                    sess = connection_acquire_session(conn, sid)
                    sess.queue.put(payload)
                elif ftype == FrameType.CLOSE:
                    connection_close_session(conn, sid)
                elif ftype == FrameType.WINDOW_UPDATE:
                    if len(payload) == WINDOW_UPDATE_STRUCT.size:
                        entry = conn.sessions.get(sid)
                        if entry is not None:
                            (increment,) = WINDOW_UPDATE_STRUCT.unpack(payload)
                            session_add_credit(entry[0], increment)

        LOG.info("slot=%d closed", slot_id)


def slot_supervisor(slot_id: int, stop: gevent.event.Event) -> None:
    backoff = 1.0

    while not stop.is_set():
        try:
            run_one_connection(slot_id)
            backoff = 1.0
        except (OSError, RuntimeError) as e:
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
    assert len(TOKEN.encode("ascii")) == TOKEN_LEN, (
        f"TOKEN must be exactly {TOKEN_LEN} bytes"
    )

    stop = gevent.event.Event()
    supervisors = [gevent.spawn(slot_supervisor, i, stop) for i in range(POOL_SIZE)]
    LOG.info("pool size=%d token=%r", POOL_SIZE, TOKEN)

    try:
        gevent.joinall(supervisors)
    except KeyboardInterrupt:
        LOG.info("shutting down")
        stop.set()
        gevent.joinall(supervisors, timeout=10)


if __name__ == "__main__":
    main()
