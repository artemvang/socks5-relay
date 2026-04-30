import socket
import struct
import select
import threading
import time

TOKEN = "1234"
RELAY_HOST = "localhost"
RELAY_PORT = 5556
MAX_FRAME_PAYLOAD = 1 << 20
CONNECT_TIMEOUT = 30

FRAME_DATA, FRAME_CLOSE = 0x01, 0x02
FRAME_HEADER = struct.Struct("!IBI")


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
    return sid, ftype, recv_exact(sock, length) if length else b""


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
    """One in-flight SOCKS session on the agent side.

    The demuxer feeds inbound bytes by writing to in_w; the session handler
    reads them from in_r as if it were the client socket. close_inbound()
    yields EOF on in_r so the handler can shut down cleanly.
    """
    def __init__(self, sid, agent_sock, write_lock):
        self.sid = sid
        self.agent_sock = agent_sock
        self.write_lock = write_lock
        self.in_r, self.in_w = socket.socketpair()

    def feed(self, data):
        try:
            self.in_w.sendall(data)
        except OSError:
            pass

    def close_inbound(self):
        for s in (self.in_w,):
            try:
                s.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass


def _socks_reply(code):
    return struct.pack("!BBBBIH", 0x05, code, 0x00, 0x01, 0, 0)


def session_handler(sess: Session):
    remote = None
    try:
        ver, cmd, _, atyp = recv_exact(sess.in_r, 4)
        if ver != 0x05 or cmd != 0x01:
            send_frame(sess.agent_sock, sess.write_lock, sess.sid, FRAME_DATA, _socks_reply(0x07))
            return

        if atyp == 0x01:
            addr = socket.inet_ntop(socket.AF_INET, recv_exact(sess.in_r, 4))
        elif atyp == 0x03:
            (dlen,) = recv_exact(sess.in_r, 1)
            addr = recv_exact(sess.in_r, dlen).decode("utf-8")
        elif atyp == 0x04:
            addr = socket.inet_ntop(socket.AF_INET6, recv_exact(sess.in_r, 16))
        else:
            send_frame(sess.agent_sock, sess.write_lock, sess.sid, FRAME_DATA, _socks_reply(0x08))
            return

        (port,) = struct.unpack("!H", recv_exact(sess.in_r, 2))
        print(f"agent: sid={sess.sid} CONNECT {addr}:{port}")

        try:
            remote = socket.create_connection((addr, port), timeout=CONNECT_TIMEOUT)
            remote.settimeout(None)
            set_keepalive(remote)
        except OSError as e:
            print(f"agent: sid={sess.sid} connect failed: {e}")
            send_frame(sess.agent_sock, sess.write_lock, sess.sid, FRAME_DATA, _socks_reply(0x05))
            return

        send_frame(sess.agent_sock, sess.write_lock, sess.sid, FRAME_DATA, _socks_reply(0x00))

        socks = [sess.in_r, remote]
        while True:
            r, _, x = select.select(socks, [], socks)
            if x:
                break
            stop = False
            for src in r:
                try:
                    data = src.recv(4096)
                except OSError:
                    stop = True
                    break
                if not data:
                    stop = True
                    break
                try:
                    if src is sess.in_r:
                        remote.sendall(data)
                    else:
                        send_frame(sess.agent_sock, sess.write_lock, sess.sid, FRAME_DATA, data)
                except OSError:
                    stop = True
                    break
            if stop:
                break
    except (ConnectionError, OSError) as e:
        print(f"agent: sid={sess.sid} error: {e}")
    finally:
        if remote is not None:
            try:
                remote.close()
            except OSError:
                pass
        try:
            send_frame(sess.agent_sock, sess.write_lock, sess.sid, FRAME_CLOSE)
        except OSError:
            pass
        for s in (sess.in_r, sess.in_w):
            try:
                s.close()
            except OSError:
                pass


def run_agent():
    relay = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    relay.connect((RELAY_HOST, RELAY_PORT))
    set_keepalive(relay)
    relay.sendall(struct.pack("!B4s", 0x42, TOKEN.encode("ascii")))
    if recv_exact(relay, 5) != b"ready":
        raise RuntimeError("bad handshake")
    print(f"agent: connected, token={TOKEN!r}")

    write_lock = threading.Lock()
    sessions: dict[int, Session] = {}
    sessions_lock = threading.Lock()

    def reap(sid):
        with sessions_lock:
            sessions.pop(sid, None)

    try:
        while True:
            sid, ftype, payload = recv_frame(relay)
            if ftype == FRAME_DATA:
                with sessions_lock:
                    sess = sessions.get(sid)
                    if sess is None:
                        sess = Session(sid, relay, write_lock)
                        sessions[sid] = sess
                        threading.Thread(
                            target=lambda s=sess: (session_handler(s), reap(s.sid)),
                            daemon=True,
                        ).start()
                sess.feed(payload)
            elif ftype == FRAME_CLOSE:
                with sessions_lock:
                    sess = sessions.pop(sid, None)
                if sess is not None:
                    sess.close_inbound()
    finally:
        with sessions_lock:
            for s in sessions.values():
                s.close_inbound()
            sessions.clear()
        relay.close()


def main():
    backoff = 1.0
    while True:
        try:
            run_agent()
            backoff = 1.0
        except (ConnectionError, OSError, RuntimeError) as e:
            print(f"agent: {e}; reconnecting in {backoff:.1f}s")
            time.sleep(backoff)
            backoff = min(backoff * 2, 30.0)
        except KeyboardInterrupt:
            print("agent: shutting down")
            return


if __name__ == "__main__":
    main()