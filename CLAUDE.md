# CLAUDE.md

Reverse SOCKS5 tunnel, ngrok-style. Two processes: a public-facing **relay** that
accepts SOCKS5 clients, and an **agent** running behind NAT that maintains
outbound connections to the relay and handles the actual proxying. Built on
gevent.

## Files

- `relay.py` — public server. Listens for SOCKS5 clients on `:5555` and for
  agent connections on `:5556`. Stateless except for the in-memory agent
  registry.
- `agent.py` — runs wherever you want traffic to egress from. Maintains a pool
  of N (default 4) connections to the relay, each registered under the same
  token. Receives multiplexed session traffic, parses SOCKS5 CONNECT requests,
  dials the targets, and pumps bytes back.

There is no third "client" component — any SOCKS5 client (curl, browser,
proxychains) connects to the relay directly.

## Wire protocol

Two layers on the agent↔relay TCP connection:

1. **Handshake** (agent → relay, once per connection):
   `0x42 || token (4 bytes ASCII)`. Relay replies `b"ready"`.

2. **Frames** (bidirectional, after handshake):
   ```
   sid (uint32 BE) | type (uint8) | length (uint32 BE) | payload (length bytes)
   ```
   Types: `0x01 DATA`, `0x02 CLOSE`. `MAX_FRAME_PAYLOAD = 1 MiB`.

A session is identified by `(agent_connection, sid)`. Sids are allocated by
the relay, monotonically per connection, wrapping at 32 bits. CLOSE for an
unknown sid is a no-op (idempotent teardown).

The first DATA frames on a new sid carry a SOCKS5 CONNECT request that the
agent parses; subsequent DATA frames are raw tunneled bytes in both directions.

## Auth

SOCKS5 username/password subnegotiation. Username is hardcoded `admin`; password
is the agent token. This is not a real auth model — anyone who learns a token
can route traffic through that agent. Fine for a single-tenant tool, replace
with TLS client certs or per-tenant credentials before exposing publicly.

## Connection pool

Each agent process opens `POOL_SIZE` (default 4) independent TCP connections to
the relay, all advertising the same token. The relay sees them as N independent
`AgentContext` entries in its registry and round-robins new sessions across
them.

This is the cheap mitigation for head-of-line blocking: a stalled `sendall` on
one connection only blocks ~1/N of in-flight sessions. Real per-session flow
control (windowing) is the proper fix and is **not** implemented yet.

Each pool slot is supervised independently — one slot reconnecting with
backoff doesn't affect the others. Initial connects are staggered to avoid
thundering-herd on the relay.

## Critical invariants

**Monkey-patch first.** Both files start with:
```python
from gevent import monkey
monkey.patch_all()
```
Anything imported before this line gets the unpatched stdlib socket and will
deadlock the gevent hub. If you add a new file, this goes at the top.

**Per-connection write lock.** `gevent.sock.sendall` yields mid-call when the
kernel send buffer fills. Two greenlets writing to the same socket can
interleave header bytes with payload bytes, desyncing the frame parser on the
other end. Every write to the agent socket goes through `write_frame`, which
serializes via `AgentContext.write_lock` (or per-`Session` `write_lock` on the
agent side). Don't bypass it.

**Greenlets that own a socket should own it exclusively.** No two greenlets
read from the same socket. The agent socket is read only by `agent_reader_loop`
on the relay, and only by `run_one_connection`'s main loop on the agent.
Per-session greenlets read from `Session.reader` (the demux queue), not the
agent socket directly.

**TCP keepalive on every long-lived socket.** Agent↔relay, client↔relay, and
agent↔target connections all call `set_keepalive`. Without this, dead-peer
detection falls back to the 2-hour Linux default and the agent sits in
`read_frame` for hours after a network partition. The `TCP_KEEPIDLE = 60`
line is load-bearing — don't comment it out.

## Concurrency model

One greenlet per role, no thread pools:

- **Relay**:
  - `StreamServer` accept loops on :5555 and :5556 (one greenlet per accept).
  - Per agent connection: one `agent_reader_loop` greenlet demuxing inbound
    frames into per-session inboxes.
  - Per SOCKS client: three greenlets — `client_to_agent` (frames the client's
    bytes), `agent_to_client` (drains the inbox to the client socket), and
    `watch_agent` (wakes the others if the agent dies).

- **Agent**:
  - `POOL_SIZE` supervisor greenlets, one per pool slot.
  - Each slot's main greenlet runs the demux loop for its connection.
  - Per session: one `session_handler` greenlet, which itself spawns two
    pumps (`session_to_remote`, `remote_to_session`).

Cancellation uses `gevent.killall(..., block=True)`. `block=True` matters —
without it, killed greenlets may still be unwinding when surrounding code
proceeds to close sockets, producing "operation on closed fd" noise.

## Running

```bash
# Relay (public side)
python relay.py

# Agent (NAT side)
python agent.py

# Test
curl -x socks5h://admin:1234@localhost:5555 https://example.com
```

`socks5h://` exercises the domain-name (`atyp=0x03`) path; plain `socks5://`
hits the IPv4 (`atyp=0x01`) path. IPv6 (`atyp=0x04`) is supported by the
agent; depends on whether the SOCKS client sends it.

Load test:
```bash
seq 100 | xargs -P 100 -I{} curl -s -o /dev/null \
  -w '%{http_code} %{time_total}\n' \
  -x socks5h://admin:1234@localhost:5555 https://example.com
```
Should produce 100 × `200`. Relay log will show ~25 sids per pool slot.

## Configuration

All knobs are module-level constants; no config file or env vars yet.

| Constant | Where | Default | Notes |
|---|---|---|---|
| `TOKEN` | agent.py | `"1234"` | Must be exactly `TOKEN_LEN` ASCII bytes. |
| `TOKEN_LEN` | both | `4` | Must match between relay and agent. |
| `POOL_SIZE` | agent.py | `4` | 4–8 is the useful range. |
| `RELAY_HOST/PORT` | agent.py | `localhost:5556` | |
| `CONNECT_TIMEOUT` | both | 10s (relay), 30s (agent) | First is "wait for any agent in pool"; second is "dial the target." |
| `MAX_FRAME_PAYLOAD` | both | 1 MiB | Frame parser rejects oversize. |
| `Session` queue maxsize | both | 64 | Per-session inbound buffer cap. ~256KB at 4KB chunks. |

## Known limitations

**No flow control between sessions sharing a connection.** A session whose
inbox fills up blocks the demuxer for the *whole connection*. With pool size
N=4, this affects 1/N of in-flight sessions. Per-session windowing (HTTP/2
or yamux style: WINDOW_UPDATE frames, per-session credit) is the proper fix.
~100 lines on top of what's here, not done yet.

**Auth is plaintext.** Token goes over the wire in cleartext on both the
agent handshake and the SOCKS5 password subnegotiation. For internet
deployment, wrap both listeners in TLS via `ssl.wrap_socket` /
`ssl.SSLContext.wrap_socket`. Both `gevent.server.StreamServer` and
`socket.create_connection` accept SSL contexts.

**No rate limiting.** Anyone who can reach `:5555` can attempt unlimited auths.

**Single relay process, no horizontal scaling.** Sessions are pinned to whichever
relay instance the agent connected to. Multi-relay would need a pub/sub layer
(Redis/NATS) for agent discovery, which is a much bigger project.

**Graceful shutdown drops sessions.** Ctrl-C kills in-flight sessions
immediately. Proper drain (stop accepting new sids, wait for existing
sessions to finish) isn't implemented.

**No metrics or structured logging.** stdlib `logging` to stdout. For
production, add `prometheus_client` and switch to `structlog` or
`python-json-logger`.

## Code conventions

- Type annotations everywhere, PEP 604 syntax (`X | Y`, not `Optional[X]`).
- `gevent.lock.RLock`, never `threading.Lock` — even though `monkey.patch_all`
  patches `threading.Lock` to be gevent-aware, using `gevent.lock` directly
  makes the intent explicit and avoids surprises if patching ever fails.
- `gevent.queue.Queue`, not `queue.Queue`, for the same reason.
- Bare `except:` is forbidden. Use `except (ConnectionError, OSError):` for
  socket cleanup, `except Exception:` with logging for anything else.
- Frame writes always go through `write_frame`. Never call `sock.sendall`
  on the agent connection directly.
- `recv_exact` for any read with a known length. Never assume one `recv`
  returns a complete protocol message.
- New long-lived sockets get `set_keepalive` immediately after creation.

## Debugging

If sessions hang and you see "no agent for token" repeatedly: the agent's
pool slots are wedged. Check `ss -tnp | grep 5556` — if you see ESTABLISHED
connections but no traffic, an inbox queue is full and the demuxer is
blocked. Bump `Session` queue maxsize or implement windowing.

If you see "agent registered" / "agent deregistered" rapidly cycling: the
handshake or framing is corrupt. Most likely cause is a `sendall` that
bypassed `write_frame`'s lock and got interleaved.

If everything just stops with no error: a blocking C extension in some
dependency isn't releasing the GIL / not gevent-aware. Set
`gevent.config.monitor_thread = True` at startup; it'll log greenlets that
block the hub for too long and tell you which call is the culprit.

If `mypy --strict` or `ruff check` start producing many errors after a
change, fix them — both are clean on the current codebase and we want to
keep it that way.

## When extending

- New frame types: add to the `FRAME_*` constants in both files. Both ends
  must understand the type or treat unknown types as protocol error
  (currently we don't — adding unknown-type handling is a good first step
  before adding new types).
- New connector: it's gevent, so blocking C extensions are the enemy.
  Vet any new dependency with `gevent.config.monitor_thread = True` under
  load before merging.
- Tests: there aren't any yet. The natural shape is a pytest fixture that
  spawns relay + agent in the same process on ephemeral ports, then runs
  SOCKS clients against it. `pytest-gevent` exists but isn't strictly needed.