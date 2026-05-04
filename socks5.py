"""SOCKS5 user/pass auth + CONNECT request parsing.

Used only by the relay's :5555 listener. Plaintext per spec — TLS the hop
out-of-band (SSH/WireGuard/stunnel) if you need it.
"""

import contextlib
import socket
import struct

from protocol import recv_exact

USERNAME: str = "admin"

OK = 0x00
FAIL = 0x05
NOT_SUPPORTED = 0x07
BAD_ATYP = 0x08


def auth(sock: socket.socket) -> str | None:
    """Run SOCKS5 user/pass subnegotiation. Return password (= tenant id) on success."""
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


def parse_connect(sock: socket.socket) -> tuple[tuple[str, int] | None, int]:
    """Parse a SOCKS5 CONNECT request. Return ((host, port), OK) or (None, error)."""
    ver, cmd, _, atyp = recv_exact(sock, 4)
    if ver != 0x05 or cmd != 0x01:
        return None, NOT_SUPPORTED
    match atyp:
        case 0x01:
            addr = socket.inet_ntop(socket.AF_INET, recv_exact(sock, 4))
        case 0x03:
            dlen = recv_exact(sock, 1)[0]
            addr = recv_exact(sock, dlen).decode("utf-8")
        case 0x04:
            addr = socket.inet_ntop(socket.AF_INET6, recv_exact(sock, 16))
        case _:
            return None, BAD_ATYP
    port = struct.unpack("!H", recv_exact(sock, 2))[0]
    return (addr, port), OK


def reply(code: int) -> bytes:
    """Build a SOCKS5 CONNECT reply packet with bind addr/port zeroed out."""
    return struct.pack("!BBBBIH", 0x05, code, 0x00, 0x01, 0, 0)


def send_reply(sock: socket.socket, code: int) -> None:
    """Best-effort send of a SOCKS5 reply; swallow errors when client is gone."""
    with contextlib.suppress(OSError):
        sock.sendall(reply(code))
