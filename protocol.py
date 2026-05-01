"""Wire protocol shared by relay and agent.

Caller MUST run ``gevent.monkey.patch_all()`` before importing this module —
otherwise ``socket`` here binds to the unpatched stdlib and blocks the hub.
"""

import contextlib
import dataclasses as dt
import enum
import socket
import struct

import gevent.event
import gevent.lock

TOKEN_LEN = 4

# Frame: sid uint32 | type uint8 | length uint16 | payload
# uint16 length caps payload at 64 KiB - 1; data is read in 4 KiB chunks anyway.
FRAME_HEADER = struct.Struct("!IBH")
MAX_FRAME_PAYLOAD = 0xFFFF

# Per-session flow control. WINDOW_UPDATE payload = uint32 increment.
WINDOW_UPDATE_STRUCT = struct.Struct("!I")
WINDOW_INITIAL = 256 * 1024
WINDOW_THRESHOLD = WINDOW_INITIAL // 2

EOF = None


class FrameType(enum.IntEnum):
    SYN = 0x42
    ACK = 0x43
    DATA = 0x01
    CLOSE = 0x02
    WINDOW_UPDATE = 0x03


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray(n)
    view = memoryview(buf)
    pos = 0
    while pos < n:
        got = sock.recv_into(view[pos:])
        if not got:
            raise ConnectionError(f"short read: wanted {n}, got {pos}")
        pos += got
    return bytes(buf)


def read_frame(sock: socket.socket) -> tuple[int, int, bytes]:
    sid, ftype, length = FRAME_HEADER.unpack(recv_exact(sock, FRAME_HEADER.size))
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


# ── per-session flow-control window ────────────────────────────────────────────


@dt.dataclass(slots=True)
class Window:
    send_credit: int = WINDOW_INITIAL
    send_event: gevent.event.Event = dt.field(default_factory=gevent.event.Event)
    recv_consumed: int = 0

    def __post_init__(self) -> None:
        self.send_event.set()


def window_take(w: Window, n: int) -> None:
    while w.send_credit < n:
        w.send_event.clear()
        w.send_event.wait()
    w.send_credit -= n


def window_add(w: Window, n: int) -> None:
    w.send_credit += n
    w.send_event.set()


def window_record(w: Window, n: int) -> int:
    w.recv_consumed += n
    if w.recv_consumed >= WINDOW_THRESHOLD:
        inc = w.recv_consumed
        w.recv_consumed = 0
        return inc
    return 0
