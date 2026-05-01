import asyncio
import logging
import random
import socket as _socket
import struct
from contextlib import suppress

TOKEN_LEN = 4
USERNAME = "admin"
CONNECT_TIMEOUT = 10.0
AGENT_HANDSHAKE_TIMEOUT = 30.0
MAX_FRAME_PAYLOAD = 1 << 20

FRAME_DATA, FRAME_CLOSE = 0x01, 0x02
FRAME_HEADER = struct.Struct("!IBI")  # sid, type, length

log = logging.getLogger("relay")


# ---------- framing ----------

async def read_frame(reader: asyncio.StreamReader):
    header = await reader.readexactly(FRAME_HEADER.size)
    sid, ftype, length = FRAME_HEADER.unpack(header)
    if length > MAX_FRAME_PAYLOAD:
        raise ConnectionError(f"oversize frame: {length}")
    payload = await reader.readexactly(length) if length else b""
    return sid, ftype, payload


def write_frame(writer: asyncio.StreamWriter, sid: int, ftype: int, payload: bytes = b""):
    """Write a full frame in one buffer call.

    Because writer.write() does not yield, header+payload land in the transport
    buffer atomically — no other coroutine can interleave bytes between them.
    """
    writer.write(FRAME_HEADER.pack(sid, ftype, len(payload)) + payload)


def set_keepalive(sock: _socket.socket) -> None:
    sock.setsockopt(_socket.SOL_SOCKET, _socket.SO_KEEPALIVE, 1)
    try:
        sock.setsockopt(_socket.IPPROTO_TCP, _socket.TCP_KEEPIDLE, 60)
        sock.setsockopt(_socket.IPPROTO_TCP, _socket.TCP_KEEPINTVL, 10)
        sock.setsockopt(_socket.IPPROTO_TCP, _socket.TCP_KEEPCNT, 3)
    except (OSError, AttributeError):
        pass


# ---------- agent registry ----------

class AgentContext:
    def __init__(self, reader, writer, token):
        self.reader = reader
        self.writer = writer
        self.token = token
        # sid -> StreamReader fed by the agent reader loop
        self.session_readers: dict[int, asyncio.StreamReader] = {}
        self._next_sid = 0
        self.alive = True

    def alloc_sid(self) -> int:
        sid = self._next_sid
        self._next_sid = (self._next_sid + 1) & 0xFFFFFFFF
        return sid


class Registry:
    def __init__(self):
        self._cv = asyncio.Condition()
        self._agents: dict[str, list[AgentContext]] = {}

    async def add(self, ctx: AgentContext):
        async with self._cv:
            self._agents.setdefault(ctx.token, []).append(ctx)
            self._cv.notify_all()

    async def remove(self, ctx: AgentContext):
        async with self._cv:
            lst = self._agents.get(ctx.token, [])
            if ctx in lst:
                lst.remove(ctx)
            if not lst:
                self._agents.pop(ctx.token, None)

    async def acquire(self, token: str, timeout: float):
        async with self._cv:
            try:
                await asyncio.wait_for(
                    self._cv.wait_for(
                        lambda: any(a.alive for a in self._agents.get(token, []))
                    ),
                    timeout=timeout,
                )
            except asyncio.TimeoutError:
                return None
            live = [a for a in self._agents.get(token, []) if a.alive]
            return random.choice(live) if live else None


# ---------- agent connection handler ----------

async def agent_reader_loop(ctx: AgentContext):
    try:
        while True:
            sid, ftype, payload = await read_frame(ctx.reader)
            sr = ctx.session_readers.get(sid)
            if ftype == FRAME_DATA:
                if sr is not None:
                    sr.feed_data(payload)
            elif ftype == FRAME_CLOSE:
                sr = ctx.session_readers.pop(sid, None)
                if sr is not None:
                    sr.feed_eof()
    except (asyncio.IncompleteReadError, ConnectionError, OSError) as e:
        log.info("agent reader exit: %s", e)
    finally:
        ctx.alive = False
        for sr in ctx.session_readers.values():
            sr.feed_eof()
        ctx.session_readers.clear()


def make_agent_handler(registry: Registry):
    async def handle(reader, writer):
        try:
            try:
                header = await asyncio.wait_for(
                    reader.readexactly(1 + TOKEN_LEN),
                    timeout=AGENT_HANDSHAKE_TIMEOUT,
                )
            except (asyncio.TimeoutError, asyncio.IncompleteReadError):
                return

            if header[0] != 0x42:
                return
            try:
                token = header[1:1 + TOKEN_LEN].decode("ascii")
            except UnicodeDecodeError:
                return

            writer.write(b"ready")
            await writer.drain()

            sock = writer.get_extra_info("socket")
            if sock is not None:
                set_keepalive(sock)

            ctx = AgentContext(reader, writer, token)
            await registry.add(ctx)
            log.info("agent registered token=%r", token)
            try:
                await agent_reader_loop(ctx)
            finally:
                await registry.remove(ctx)
                log.info("agent deregistered token=%r", token)
        finally:
            writer.close()
            with suppress(Exception):
                await writer.wait_closed()
    return handle


# ---------- SOCKS5 client handler ----------

async def socks_auth(reader, writer):
    try:
        ver, nmethods = await reader.readexactly(2)
        if ver != 0x05:
            return None
        methods = await reader.readexactly(nmethods)
    except asyncio.IncompleteReadError:
        return None

    if 0x02 not in methods:
        writer.write(struct.pack("!BB", 0x05, 0xFF))
        await writer.drain()
        return None
    writer.write(struct.pack("!BB", 0x05, 0x02))
    await writer.drain()

    try:
        sub_ver, ulen = await reader.readexactly(2)
        if sub_ver != 0x01:
            return None
        uname = (await reader.readexactly(ulen)).decode("utf-8", errors="replace")
        plen = (await reader.readexactly(1))[0]
        token = (await reader.readexactly(plen)).decode("utf-8", errors="replace")
    except asyncio.IncompleteReadError:
        return None

    ok = uname == USERNAME
    writer.write(struct.pack("!BB", 0x01, 0x00 if ok else 0x01))
    await writer.drain()
    return token if ok else None


def make_socks_handler(registry: Registry):
    async def handle(client_reader, client_writer):
        try:
            token = await socks_auth(client_reader, client_writer)
            if token is None:
                return

            sock = client_writer.get_extra_info("socket")
            if sock is not None:
                set_keepalive(sock)

            ctx = await registry.acquire(token, CONNECT_TIMEOUT)
            if ctx is None:
                log.info("no agent for token=%r", token)
                return

            sid = ctx.alloc_sid()
            session_reader = asyncio.StreamReader()
            ctx.session_readers[sid] = session_reader
            log.info("opened sid=%d token=%r", sid, token)

            async def client_to_agent():
                try:
                    while ctx.alive:
                        data = await client_reader.read(4096)
                        if not data:
                            return
                        write_frame(ctx.writer, sid, FRAME_DATA, data)
                        await ctx.writer.drain()
                except (ConnectionError, OSError):
                    return

            async def agent_to_client():
                try:
                    while True:
                        data = await session_reader.read(4096)
                        if not data:
                            return
                        client_writer.write(data)
                        await client_writer.drain()
                except (ConnectionError, OSError):
                    return

            c2a = asyncio.create_task(client_to_agent())
            a2c = asyncio.create_task(agent_to_client())
            try:
                _, pending = await asyncio.wait(
                    {c2a, a2c}, return_when=asyncio.FIRST_COMPLETED
                )
                for t in pending:
                    t.cancel()
                for t in pending:
                    with suppress(asyncio.CancelledError, Exception):
                        await t
            finally:
                ctx.session_readers.pop(sid, None)
                if ctx.alive:
                    with suppress(ConnectionError, OSError):
                        write_frame(ctx.writer, sid, FRAME_CLOSE)
                        await ctx.writer.drain()
                log.info("closed sid=%d", sid)
        finally:
            client_writer.close()
            with suppress(Exception):
                await client_writer.wait_closed()
    return handle


# ---------- main ----------

async def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(message)s",
    )
    registry = Registry()

    socks_server = await asyncio.start_server(
        make_socks_handler(registry), "0.0.0.0", 5555,
    )
    agent_server = await asyncio.start_server(
        make_agent_handler(registry), "0.0.0.0", 5556,
    )
    log.info("SOCKS on :5555, agent on :5556")

    async with socks_server, agent_server:
        await asyncio.gather(
            socks_server.serve_forever(),
            agent_server.serve_forever(),
        )


if __name__ == "__main__":
    with suppress(KeyboardInterrupt):
        asyncio.run(main())