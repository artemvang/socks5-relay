import asyncio
import logging
import socket as _socket
import struct
from contextlib import suppress

TOKEN = "1234"
RELAY_HOST = "kecyk.io"
RELAY_PORT = 5556
CONNECT_TIMEOUT = 30.0
MAX_FRAME_PAYLOAD = 1 << 20

FRAME_DATA, FRAME_CLOSE = 0x01, 0x02
FRAME_HEADER = struct.Struct("!IBI")

log = logging.getLogger("agent")


async def read_frame(reader):
    header = await reader.readexactly(FRAME_HEADER.size)
    sid, ftype, length = FRAME_HEADER.unpack(header)
    if length > MAX_FRAME_PAYLOAD:
        raise ConnectionError(f"oversize frame: {length}")
    payload = await reader.readexactly(length) if length else b""
    return sid, ftype, payload


def write_frame(writer, sid, ftype, payload=b""):
    writer.write(FRAME_HEADER.pack(sid, ftype, len(payload)) + payload)


def set_keepalive(sock):
    sock.setsockopt(_socket.SOL_SOCKET, _socket.SO_KEEPALIVE, 1)
    try:
        sock.setsockopt(_socket.IPPROTO_TCP, _socket.TCP_KEEPIDLE, 60)
        sock.setsockopt(_socket.IPPROTO_TCP, _socket.TCP_KEEPINTVL, 10)
        sock.setsockopt(_socket.IPPROTO_TCP, _socket.TCP_KEEPCNT, 3)
    except (OSError, AttributeError):
        pass


def socks_reply(code: int) -> bytes:
    return struct.pack("!BBBBIH", 0x05, code, 0x00, 0x01, 0, 0)


class Session:
    __slots__ = ("sid", "relay_writer", "reader")

    def __init__(self, sid, relay_writer):
        self.sid = sid
        self.relay_writer = relay_writer
        self.reader = asyncio.StreamReader()


async def parse_connect(session):
    """Parse a SOCKS5 CONNECT request from the session reader."""
    head = await session.reader.readexactly(4)
    ver, cmd, _, atyp = head
    if ver != 0x05 or cmd != 0x01:
        return None, 0x07

    if atyp == 0x01:
        addr = _socket.inet_ntop(_socket.AF_INET, await session.reader.readexactly(4))
    elif atyp == 0x03:
        dlen = (await session.reader.readexactly(1))[0]
        addr = (await session.reader.readexactly(dlen)).decode("utf-8")
    elif atyp == 0x04:
        addr = _socket.inet_ntop(_socket.AF_INET6, await session.reader.readexactly(16))
    else:
        return None, 0x08

    port = struct.unpack("!H", await session.reader.readexactly(2))[0]
    return (addr, port), 0x00


async def session_handler(session):
    remote_writer = None
    try:
        try:
            target, status = await parse_connect(session)
        except asyncio.IncompleteReadError:
            return
        if status != 0x00:
            write_frame(session.relay_writer, session.sid, FRAME_DATA, socks_reply(status))
            await session.relay_writer.drain()
            return

        addr, port = target
        log.info("sid=%d CONNECT %s:%d", session.sid, addr, port)

        try:
            remote_reader, remote_writer = await asyncio.wait_for(
                asyncio.open_connection(addr, port),
                timeout=CONNECT_TIMEOUT,
            )
            sock = remote_writer.get_extra_info("socket")
            if sock is not None:
                set_keepalive(sock)
        except (OSError, asyncio.TimeoutError) as e:
            log.info("sid=%d connect failed: %s", session.sid, e)
            write_frame(session.relay_writer, session.sid, FRAME_DATA, socks_reply(0x05))
            await session.relay_writer.drain()
            return

        write_frame(session.relay_writer, session.sid, FRAME_DATA, socks_reply(0x00))
        await session.relay_writer.drain()

        async def session_to_remote():
            try:
                while True:
                    data = await session.reader.read(4096)
                    if not data:
                        return
                    remote_writer.write(data)
                    await remote_writer.drain()
            except (ConnectionError, OSError):
                return

        async def remote_to_session():
            try:
                while True:
                    data = await remote_reader.read(4096)
                    if not data:
                        return
                    write_frame(session.relay_writer, session.sid, FRAME_DATA, data)
                    await session.relay_writer.drain()
            except (ConnectionError, OSError):
                return

        s2r = asyncio.create_task(session_to_remote())
        r2s = asyncio.create_task(remote_to_session())
        _, pending = await asyncio.wait({s2r, r2s}, return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()
        for t in pending:
            with suppress(asyncio.CancelledError, Exception):
                await t
    except asyncio.CancelledError:
        raise
    except Exception as e:
        log.info("sid=%d error: %s", session.sid, e)
    finally:
        if remote_writer is not None:
            remote_writer.close()
            with suppress(Exception):
                await remote_writer.wait_closed()
        with suppress(ConnectionError, OSError):
            write_frame(session.relay_writer, session.sid, FRAME_CLOSE)
            await session.relay_writer.drain()


async def run_agent():
    reader, writer = await asyncio.open_connection(RELAY_HOST, RELAY_PORT)
    sock = writer.get_extra_info("socket")
    if sock is not None:
        set_keepalive(sock)

    writer.write(struct.pack("!B4s", 0x42, TOKEN.encode("ascii")))
    await writer.drain()
    if (await reader.readexactly(5)) != b"ready":
        raise RuntimeError("bad handshake")
    log.info("connected, token=%r", TOKEN)

    sessions: dict[int, tuple[Session, asyncio.Task]] = {}

    def on_done(sid):
        sessions.pop(sid, None)

    try:
        while True:
            sid, ftype, payload = await read_frame(reader)
            if ftype == FRAME_DATA:
                entry = sessions.get(sid)
                if entry is None:
                    sess = Session(sid, writer)
                    task = asyncio.create_task(session_handler(sess))
                    task.add_done_callback(lambda _, s=sid: on_done(s))
                    sessions[sid] = (sess, task)
                else:
                    sess = entry[0]
                sess.reader.feed_data(payload)
            elif ftype == FRAME_CLOSE:
                entry = sessions.pop(sid, None)
                if entry is not None:
                    entry[0].reader.feed_eof()
    finally:
        for sess, task in list(sessions.values()):
            sess.reader.feed_eof()
            task.cancel()
        for _, task in list(sessions.values()):
            with suppress(asyncio.CancelledError, Exception):
                await task
        writer.close()
        with suppress(Exception):
            await writer.wait_closed()


async def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(message)s",
    )
    backoff = 1.0
    while True:
        try:
            await run_agent()
            backoff = 1.0
        except (ConnectionError, OSError, RuntimeError, asyncio.IncompleteReadError) as e:
            log.info("%s; reconnecting in %.1fs", e, backoff)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30.0)


if __name__ == "__main__":
    with suppress(KeyboardInterrupt):
        asyncio.run(main())
