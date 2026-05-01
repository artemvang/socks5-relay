from gevent import monkey

monkey.patch_all()

import typing as t
import contextlib
import logging
import random
import socket
import ssl
import struct
import dataclasses as dt

import gevent
import gevent.event
import gevent.lock
import gevent.queue

from protocol import (
    EOF,
    WINDOW_UPDATE_STRUCT,
    FrameType,
    Window,
    read_frame,
    set_keepalive,
    window_add,
    window_record,
    window_take,
    write_frame,
)

RELAY_HOST = "localhost"
RELAY_PORT = 5556
CONNECT_TIMEOUT = 30.0
POOL_SIZE = 8
MAX_BACKOFF = 30.0

# mTLS material. Agent presents agent-<tenant>.{crt,key}; verifies relay cert
# against ca.crt. Tenant id = agent cert subject CN, so make sure both sides
# agree.
AGENT_CERT = "certs/agent-1234.crt"
AGENT_KEY = "certs/agent-1234.key"
RELAY_CA = "certs/ca.crt"
RELAY_SNI = "relay"  # server name on relay's cert; checked against SAN

LOG = logging.getLogger("agent")


# ── data classes ───────────────────────────────────────────────────────────────
# Pure data containers — no business logic. All behaviour lives in functions below.


@dt.dataclass(slots=True)
class Session:
    sid: int
    relay_sock: socket.socket
    write_lock: gevent.lock.RLock  # shared with owning Connection
    queue: gevent.queue.Queue = dt.field(default_factory=gevent.queue.Queue)
    buf: bytearray = dt.field(default_factory=bytearray)
    eof: bool = False
    window: Window = dt.field(default_factory=Window)


@dt.dataclass
class Connection:
    slot_id: int
    sock: socket.socket
    write_lock: gevent.lock.RLock = dt.field(default_factory=gevent.lock.RLock)
    sessions: dict[int, tuple[Session, gevent.Greenlet]] = dt.field(default_factory=dict)


# ── TLS ────────────────────────────────────────────────────────────────────────


def make_client_ssl_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=AGENT_CERT, keyfile=AGENT_KEY)
    ctx.load_verify_locations(cafile=RELAY_CA)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


# ── session read buffer (SOCKS5 parse + bulk pump share the same queue) ────────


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
    if not sess.buf and not _session_pull(sess):
        return b""
    n = min(max_bytes, len(sess.buf))
    out = bytes(sess.buf[:n])
    del sess.buf[:n]
    return out


# ── connection operations ──────────────────────────────────────────────────────


@contextlib.contextmanager
def connection_new(
    slot_id: int, sock: socket.socket
) -> t.Generator[Connection, None, None]:
    conn = Connection(slot_id=slot_id, sock=sock)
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


def socks_reply(code: int) -> bytes:
    return struct.pack("!BBBBIH", 0x05, code, 0x00, 0x01, 0, 0)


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
    try:
        target, status = parse_connect(sess)
    except ConnectionError:
        return

    if target is None:
        with contextlib.suppress(OSError, ssl.SSLError):
            write_frame(sess.relay_sock, sess.write_lock, sess.sid, FrameType.DATA, socks_reply(status))
        return

    addr, port = target
    LOG.info("sid=%d CONNECT %s:%d", sess.sid, addr, port)

    try:
        remote = socket.create_connection((addr, port), timeout=CONNECT_TIMEOUT)
    except (OSError, socket.timeout) as e:
        LOG.info("sid=%d connect failed: %s", sess.sid, e)
        with contextlib.suppress(OSError, ssl.SSLError):
            write_frame(sess.relay_sock, sess.write_lock, sess.sid, FrameType.DATA, socks_reply(0x05))
        return

    remote.settimeout(None)
    set_keepalive(remote)

    try:
        write_frame(sess.relay_sock, sess.write_lock, sess.sid, FrameType.DATA, socks_reply(0x00))

        def session_to_remote() -> None:
            try:
                while True:
                    data = session_read_some(sess, 4096)
                    if not data:
                        return
                    remote.sendall(data)
                    inc = window_record(sess.window, len(data))
                    if inc:
                        write_frame(
                            sess.relay_sock,
                            sess.write_lock,
                            sess.sid,
                            FrameType.WINDOW_UPDATE,
                            WINDOW_UPDATE_STRUCT.pack(inc),
                        )
            except (OSError, ssl.SSLError):
                return

        def remote_to_session() -> None:
            try:
                while True:
                    data = remote.recv(4096)
                    if not data:
                        return
                    window_take(sess.window, len(data))
                    write_frame(
                        sess.relay_sock, sess.write_lock, sess.sid, FrameType.DATA, data
                    )
            except (OSError, ssl.SSLError):
                return

        g1 = gevent.spawn(session_to_remote)
        g2 = gevent.spawn(remote_to_session)
        try:
            gevent.wait([g1, g2], count=1)
        finally:
            gevent.killall([g1, g2], block=True)
            with contextlib.suppress(OSError, ssl.SSLError):
                write_frame(sess.relay_sock, sess.write_lock, sess.sid, FrameType.CLOSE)
    finally:
        remote.close()


# ── connection lifecycle ───────────────────────────────────────────────────────


def run_one_connection(slot_id: int, ctx: ssl.SSLContext) -> None:
    raw = socket.create_connection((RELAY_HOST, RELAY_PORT))
    try:
        sock = ctx.wrap_socket(raw, server_hostname=RELAY_SNI)
    except (ssl.SSLError, OSError):
        raw.close()
        raise

    with sock, connection_new(slot_id, sock) as conn:
        set_keepalive(sock)
        LOG.info("slot=%d connected (TLS %s)", slot_id, sock.version())

        while True:
            sid, ftype, payload = read_frame(sock)
            if ftype == FrameType.DATA:
                sess = connection_acquire_session(conn, sid)
                sess.queue.put(payload)
            elif ftype == FrameType.CLOSE:
                connection_close_session(conn, sid)
            elif ftype == FrameType.WINDOW_UPDATE:
                entry = conn.sessions.get(sid)
                if entry is not None and len(payload) == WINDOW_UPDATE_STRUCT.size:
                    (inc,) = WINDOW_UPDATE_STRUCT.unpack(payload)
                    window_add(entry[0].window, inc)


def slot_supervisor(slot_id: int, ctx: ssl.SSLContext, stop: gevent.event.Event) -> None:
    backoff = 1.0

    while not stop.is_set():
        try:
            run_one_connection(slot_id, ctx)
            backoff = 1.0
        except (OSError, ssl.SSLError, RuntimeError) as e:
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
