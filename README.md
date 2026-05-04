# socks-relay

A reverse SOCKS5 tunnel — ngrok-shaped, but for SOCKS5 instead of HTTP. Two
processes:

- **`relay`** — runs on a public host. Accepts SOCKS5 clients on `:5555` and
  agent control connections on `:5556`. Stateless except for an in-memory
  agent registry.
- **`agent`** — runs wherever you want traffic to egress from (typically
  behind NAT). Maintains a pool of outbound TLS+HTTP/2 connections to the
  relay.

The agent ↔ relay channel is **HTTP/2 over mTLS**, with roles inverted from
the usual setup: the agent dials the TCP connection but acts as the HTTP/2
**server**; the relay accepts the TCP connection but acts as the HTTP/2
**client**. This is what lets a public-facing relay initiate tunneled streams
into an agent that lives behind NAT.

There is no separate "client" component. Any SOCKS5 client (curl, browser,
proxychains) talks to the relay directly.

---

## Table of contents

- [socks-relay](#socks-relay)
  - [Table of contents](#table-of-contents)
  - [Architecture](#architecture)
  - [Why this shape](#why-this-shape)
  - [Relay deep dive](#relay-deep-dive)
    - [Listeners](#listeners)
    - [Per-stream lifecycle](#per-stream-lifecycle)
    - [Wire protocol](#wire-protocol)
    - [Authentication](#authentication)
    - [Tenant routing \& connection pool](#tenant-routing--connection-pool)
    - [Concurrency model](#concurrency-model)
    - [Flow control](#flow-control)
    - [Idle keepalive (PING)](#idle-keepalive-ping)
    - [Graceful shutdown (GOAWAY)](#graceful-shutdown-goaway)
    - [HTTP/2 event handling](#http2-event-handling)
  - [Setup](#setup)
  - [Running](#running)
  - [Configuration](#configuration)
  - [Testing](#testing)
  - [Known limitations](#known-limitations)

---

## Architecture

```
                                ┌─────────────────────────────┐
                                │           RELAY             │
                                │       (public host)         │
                                │                             │
   SOCKS5 client                │   :5555  SOCKS5 plaintext   │
   (curl/browser) ─────────────►│   :5556  mTLS + HTTP/2      │
                                │                             │
                                └────────▲────────────────────┘
                                         │
                                         │  HTTP/2 over mTLS
                                         │  (8 connections per agent,
                                         │   relay = h2 client,
                                         │   agent  = h2 server)
                                         │
                                         │
                                ┌────────┴─────────┐
                                │      AGENT       │
                                │  (behind NAT)    │
                                └────────┬─────────┘
                                         │
                                         │  TCP to target
                                         ▼
                                  example.com:443
```

End-to-end, a single SOCKS5 request looks like:

```mermaid
sequenceDiagram
    autonumber
    participant C as SOCKS5 client
    participant R as Relay
    participant A as Agent
    participant T as Target server

    Note over A,R: Agent dialed earlier; 8 TLS+H2 conns are already idle
    C->>R: TCP connect 5555
    C->>R: SOCKS5 greeting + user/pass auth (pwd = tenant id)
    R-->>C: auth OK
    C->>R: SOCKS5 CONNECT host port
    R->>A: HTTP/2 extended-CONNECT stream, authority = host port
    A->>T: TCP connect host port
    T-->>A: TCP established
    A-->>R: HTTP/2 status 200
    R-->>C: SOCKS5 reply 0x00 (succeeded)
    par bidirectional bytes
        C->>R: bytes
        R->>A: DATA frames
        A->>T: bytes
    and
        T->>A: bytes
        A->>R: DATA frames
        R->>C: bytes
    end
    C--xR: FIN / RST
    R->>A: END_STREAM or RST_STREAM
    A--xT: close target socket
```

---

## Why this shape

A few choices that look weird in isolation:

**Inverted HTTP/2 roles.** Usually whoever dials TCP is the HTTP/2 client.
Here the agent dials, but the *relay* needs to be the side that opens streams
(because it's the side that receives external SOCKS requests). HTTP/2
explicitly allows this — the dialing party can configure itself as the
`server_side` of `H2Connection`.

**Extended CONNECT (RFC 8441), not classic CONNECT.** The `h2` library
rejects classic CONNECT (RFC 7540 §8.3) because it requires `:scheme` and
`:path` even when `:method=CONNECT`. So we use extended CONNECT with a private
`:protocol=bytestream` marker. The agent enables
`SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` so the relay is allowed to send these.

**Pool of N independent connections (default 8).** Single-TCP HTTP/2 has
head-of-line blocking at the kernel level: a stalled `sendall` blocks every
in-flight stream sharing that socket. Eight independent TCP connections cost
almost nothing and limit blast radius to ~1/N of streams.

**mTLS as the only agent-side credential.** No bearer tokens, no shared
secrets — the cert IS the credential, and the cert's subject CN IS the
tenant id.

---

## Relay deep dive

### Listeners

The relay runs two `gevent.server.StreamServer` instances:

| Port  | Purpose                  | Transport                | Handler         |
|-------|--------------------------|--------------------------|-----------------|
| 5555  | SOCKS5 client ingress    | plaintext TCP            | `handle_socks`  |
| 5556  | Agent control plane      | TLS 1.3 + ALPN h2 + mTLS | `handle_agent`  |

Both are bound to `0.0.0.0`. **`:5555` should be firewalled to localhost in
production** and reached via SSH/WireGuard/Tailscale — see
[Known limitations](#known-limitations).

The agent listener wraps incoming sockets with a server-side `SSLContext`
configured to:

- accept only TLS 1.3,
- advertise ALPN `h2`,
- require a client certificate (`CERT_REQUIRED`),
- verify it against `certs/ca.crt`.

If the peer fails to negotiate `h2` or the cert has no CN, the connection is
dropped with a log line and no further work is done.

### Per-stream lifecycle

A single SOCKS5 request maps to a single HTTP/2 stream on whichever pool slot
round-robin happens to pick.

```mermaid
stateDiagram-v2
    [*] --> SocksAuth: client connects :5555
    SocksAuth --> SocksParse: auth OK (pwd = tenant)
    SocksAuth --> [*]: bad auth / EOF
    SocksParse --> PickAgent: CONNECT host:port parsed
    SocksParse --> ReplyFail: bad atyp / parse error
    PickAgent --> SendHeaders: live agent found
    PickAgent --> ReplyFail: no agent for tenant
    SendHeaders --> WaitResponse: extended-CONNECT sent
    WaitResponse --> Pump: status 200
    WaitResponse --> ReplyFail: status != 200 / agent died
    Pump --> Closed: either side closed
    ReplyFail --> [*]
    Closed --> [*]: RST_STREAM, deregister
```

The relay-side handlers that drive this:

- `handle_socks` — the StreamServer callback. Runs SOCKS5 user/pass auth,
  parses the CONNECT, picks an agent, opens a stream, waits for `:status`,
  then enters the bidirectional pump.
- `stream_open` — sends extended-CONNECT headers under the per-conn write
  lock and registers the new `Stream` in `AgentConn.streams`.
- `_pump_pair` — spawns two pump greenlets (`client_to_agent` and
  `agent_to_client`) and waits for either to finish or the agent connection
  to die.
- `stream_reset` — sends `RST_STREAM` and removes the stream. Idempotent.

### Wire protocol

The agent ↔ relay TCP connection is wrapped in TLS 1.3 (mTLS, both sides
present certs) with ALPN `h2`. After the handshake, both sides speak HTTP/2.

For each tunneled session, the relay (HTTP/2 client) sends an extended CONNECT
request:

```
:method    = CONNECT
:scheme    = https
:path      = /
:authority = example.com:443
:protocol  = bytestream
```

The agent receives a `RequestReceived` event, dials `example.com:443`, and
responds:

- `:status = 200` once the TCP connection is established, then DATA frames
  carry payload in both directions, or
- `:status = 502` if the dial failed, or
- `:status = 400` if the request was malformed (missing/bad `:authority`,
  wrong method).

After the 200, the stream body is just bytes. `h2` handles framing and flow
control. Either side can close cleanly with `END_STREAM` or abort with
`RST_STREAM`.

### Authentication

Two completely separate auth layers:

```
   SOCKS5 client ──[plaintext SOCKS5 user/pass]──► Relay
                                                     │
                                                     │ tenant routing
                                                     ▼
   Relay ──[mTLS, peer cert CN = tenant id]──► Agent
```

| Hop                      | Mechanism            | What it gates                                |
|--------------------------|----------------------|----------------------------------------------|
| client → relay (`:5555`) | SOCKS5 user/pass     | which tenant the request routes to           |
| relay → agent (`:5556`)  | mTLS (X.509)         | who is allowed to *register as* an agent     |

On the SOCKS5 hop, the username is hardcoded `admin` and the password is
treated as the tenant id. **The password is not a cryptographic secret** —
anyone who reaches `:5555` and learns the tenant id can route through that
tenant's agent. That hop is meant to be reached over a private network.

On the agent hop, mTLS is the only credential. Both sides verify against the
same CA (`certs/ca.crt`). The relay reads the agent's cert subject CN with
`peer_cert_cn()` and uses it directly as the tenant id — no separate
registration step, no token exchange.

To onboard a new tenant: `./gen_certs.sh <tenant_id>` produces an agent
cert+key pair with `CN=<tenant_id>`, signed by the existing CA.

### Tenant routing & connection pool

Each agent process opens `POOL_SIZE` (default 8) independent mTLS+H2
connections to the relay. The relay sees them as N independent `AgentConn`
entries — all with the same tenant id, all registered under the same key in
`Registry.agents`:

```
Registry
├── agents
│     ├── "1234" → [AgentConn₀, AgentConn₁, …, AgentConn₇]
│     └── "5678" → [AgentConn₀]
└── rr_cursor
      ├── "1234" → 42
      └── "5678" →  3
```

`registry_pick(reg, tenant)` round-robins across the live entries for that
tenant:

```python
cursor = reg.rr_cursor.get(tenant, 0)
reg.rr_cursor[tenant] = cursor + 1
return live[cursor % len(live)]
```

The `registry_register` context manager handles add/remove atomically: on
entry it appends to `agents[tenant]`; on exit it removes the entry, drops
the per-tenant rr cursor if no slots remain, marks the connection dead,
and signals every in-flight stream to terminate.

**Why this pool design, not a single connection?**

- Each pool slot is supervised independently in `slot_supervisor` on the
  agent side. One slot reconnecting with backoff doesn't affect the other
  seven.
- A stalled `sendall` on one TCP connection blocks every stream sharing it,
  but only ~1/N of streams overall.
- Streams within a single H2 connection still benefit from h2 multiplexing;
  the pool is purely about TCP-level parallelism and fault isolation.

### Concurrency model

The relay is built on [gevent](https://www.gevent.org/) — all I/O is
greenlet-based, no threads, no thread pools.

```mermaid
graph TD
    AS["StreamServer 5555 (handle_socks)"]
    AGS["StreamServer 5556 (handle_agent)"]

    subgraph perAgent ["Per agent connection"]
        RL["reader_loop"]
        PL["pinger_loop"]
    end

    subgraph perClient ["Per SOCKS5 client"]
        HS["handler greenlet"]
        P1["client_to_agent pump"]
        P2["agent_to_client pump"]
    end

    AGS --> RL
    AGS --> PL
    AS --> HS
    HS --> P1
    HS --> P2
```

Greenlet roles:

| Greenlet          | One per…           | Job                                                       |
|-------------------|--------------------|-----------------------------------------------------------|
| StreamServer      | listener           | accept loop                                               |
| `handle_agent`    | agent connection   | drive the handler until disconnect                        |
| `reader_loop`     | agent connection   | demux `h2` events, route to streams, update flow state    |
| `pinger_loop`     | agent connection   | idle keepalive                                            |
| `handle_socks`    | SOCKS5 client      | auth, parse, open stream, wait for response, run pumps    |
| `client_to_agent` | SOCKS5 stream      | client socket → h2 send_data                              |
| `agent_to_client` | SOCKS5 stream      | h2 inbox → client socket; ack consumed bytes              |

**Two important invariants that make this work:**

1. **Single reader per connection.** Only `reader_loop` calls `sock.recv()`
   and `h2.receive_data()`. Per-stream greenlets read from `Stream.inbox`
   (a `gevent.queue.Queue`), never from the underlying socket.

2. **Per-connection write lock around all `h2` mutations + `sendall`.** Every
   call to `conn.h2.<...>` plus the subsequent `conn.sock.sendall(...)` is
   held under `conn.write_lock` (a `gevent.lock.RLock`). Without this:
   - two greenlets calling `send_data` interleave — `h2`'s state machine
     corrupts;
   - even if state is correct, `gevent.sock.sendall` yields mid-call when
     the kernel send buffer fills, so two concurrent writers can interleave
     bytes on the wire and desync the peer's HPACK decoder.

   The shared helpers (`h2_flush`, `h2_send_data`, `h2_ack`, `h2_goaway`)
   acquire the lock for you. Don't call `h2` methods directly without it.

Cancellation always uses `gevent.killall(..., block=True)`. `block=True`
matters — without it, killed greenlets may still be unwinding when
surrounding code closes sockets, producing "operation on closed fd" noise.

### Flow control

HTTP/2 has per-stream and connection-level flow control windows. Both sides
configure:

- `SETTINGS_INITIAL_WINDOW_SIZE = 1 MiB` (per-stream receive window).
- Connection-level recv window bumped by `+16 MiB` at startup (default is
  64 KiB-1, way too small).

When a writer would overrun the local send window, it parks on a
connection-wide `gevent.event.Event`:

```python
# h2_send_data, simplified
while pos < n and conn.alive:
    with conn.write_lock:
        window = conn.h2.local_flow_control_window(sid)
        if window > 0:
            send a chunk; continue

    # window is 0 — wait for the reader to wake us
    conn.flow_event.clear()
    if conn.h2.local_flow_control_window(sid) > 0:
        continue                # raced with WINDOW_UPDATE; retry
    conn.flow_event.wait()
```

The reader pulses `flow_event.set()` on every `WindowUpdated` and
`RemoteSettingsChanged` event. The clear-then-recheck-then-wait pattern is
deliberate: it's the standard fix for the missed-wakeup race when an event
arrives between the window check and the wait. Don't simplify it.

The receive side calls `h2_ack(conn, sid, flow_length)` after each
`sock.sendall()` to peer, which forwards a `WINDOW_UPDATE` back. Note the
`flow_length` (which counts padding) is what `h2` wants, not `len(data)`.

### Idle keepalive (PING)

`pinger_loop` runs once per agent connection and is the project's
application-level liveness check on top of TCP keepalive.

```mermaid
stateDiagram-v2
    [*] --> Sleeping
    Sleeping --> SendingPing: every PING_INTERVAL (30s)
    SendingPing --> Sleeping: pending_ping = now
    Sleeping --> Check: PING_INTERVAL elapsed
    Check --> Sleeping: pending_ping cleared (ack received)
    Check --> Dead: pending_ping == previous timestamp
    Dead --> [*]: alive=False, sock.shutdown(SHUT_RDWR)
```

Mechanics:

1. Send a PING with the 8-byte payload set to `time.monotonic()`.
2. Store that timestamp in `conn.pending_ping`.
3. The reader clears `pending_ping` when it sees `PingAckReceived`.
4. After `PING_INTERVAL`, if `pending_ping` is still the same timestamp →
   peer is dead. Set `conn.alive = False` and `socket.shutdown(SHUT_RDWR)`.
5. The reader's `recv` returns EOF on the shutdown socket → reader exits →
   per-conn cleanup runs → on the agent side, the supervisor reconnects.

Why bother on top of `SO_KEEPALIVE`? TCP keepalive only catches dead *links*;
it doesn't catch a wedged peer process whose kernel still ACKs TCP segments
but whose userspace stopped reading. PINGs catch that.

### Graceful shutdown (GOAWAY)

On `SIGINT`, `main()` does not just kill everything:

```mermaid
sequenceDiagram
    participant SIG as SIGINT
    participant MAIN as relay main
    participant SS as Listener servers
    participant AC as Live agent conns
    participant SH as In-flight stream handlers

    SIG->>MAIN: KeyboardInterrupt
    MAIN->>SS: stop_accepting
    Note over SS: existing handlers keep running
    MAIN->>AC: h2_goaway on each
    Note over AC,SH: in-flight streams drain
    MAIN->>MAIN: gevent.sleep 2
    MAIN->>SS: with-block exit, server.stop
    Note over SH: any stragglers killed
```

The same path is reachable from the reader on a protocol error: the
`except ProtocolError` arm in `reader_loop` calls
`h2_goaway(conn, ErrorCodes.PROTOCOL_ERROR)` so a misbehaving peer gets a
reason in the GOAWAY before the socket closes.

### HTTP/2 event handling

`reader_loop` calls `_dispatch(conn, ev)` for each event yielded by `h2`.
The relay is the *client* on the agent connection, so the events it sees
are different from the agent's.

| Event                       | What the relay does                                                    |
|-----------------------------|------------------------------------------------------------------------|
| `ResponseReceived`          | record `:status`, set `Stream.response_event` to wake the SOCKS handler |
| `DataReceived`              | push `(data, flow_controlled_length)` onto the stream's inbox          |
| `StreamEnded`               | inbox EOF marker (`None`); pumps drain and exit                        |
| `StreamReset`               | inbox EOF; SOCKS handler tears down                                    |
| `WindowUpdated`             | pulse `flow_event` to wake stalled writers                             |
| `RemoteSettingsChanged`     | same — `INITIAL_WINDOW_SIZE` change retroactively grows send windows   |
| `PushedStreamReceived`      | defensively `RST_STREAM` (push is disabled, but reject any anyway)     |
| `PingAckReceived`           | clear `conn.pending_ping`                                              |
| `ConnectionTerminated`      | `conn.alive = False`; reader exits next iteration                      |

Inbound PINGs are auto-ACKed by `h2` internally; the corresponding
`PingReceived` event is intentionally ignored. So are `TrailersReceived`,
`InformationalResponseReceived`, `SettingsAcknowledged`, `PriorityUpdated`,
`AlternativeServiceAvailable`, and `UnknownFrameReceived` — they're either
structurally impossible in this protocol or already handled correctly inside
`h2`.

---

## Setup

```bash
# Generate test certs:
#   - ca.{crt,key}
#   - relay.{crt,key} (SAN: relay)
#   - agent-1234.{crt,key} (CN: 1234)
./gen_certs.sh

# Install dependencies (gevent, h2)
uv sync
```

For multi-tenant: `./gen_certs.sh <tenant_id>` reuses the existing CA + relay
cert and produces a fresh agent cert with the requested CN.

## Running

Three terminals:

```bash
# 1. Relay (public side) — listens on :5555 and :5556
uv run relay.py

# 2. Agent (NAT side) — opens 8 outbound mTLS+H2 connections to the relay
uv run agent.py

# 3. SOCKS5 client (any host that can reach :5555)
curl -x socks5h://admin:1234@localhost:5555 https://example.com
```

`socks5h://` keeps name resolution on the relay side (atyp=0x03, domain).
Plain `socks5://` resolves locally and sends an IPv4 literal (atyp=0x01).
IPv6 literals (atyp=0x04) are also supported by the parser.

Concurrency check:

```bash
seq 100 | xargs -P 100 -I{} curl -s -o /dev/null \
  -w '%{http_code}\n' \
  -x socks5h://admin:1234@localhost:5555 https://example.com \
  | sort | uniq -c
# expected: 100 × 200
```

The relay log will show stream IDs growing monotonically (1, 3, 5, ...) and
distributed across the 8 pool slots.

## Configuration

All knobs are module-level constants. No config file or env vars yet.

| Constant            | File          | Default                        | Notes                                                |
|---------------------|---------------|--------------------------------|------------------------------------------------------|
| `RELAY_HOST`        | `agent.py`    | `kecyk.io`                     | Relay address the agent dials.                       |
| `RELAY_PORT`        | `agent.py`    | `5556`                         |                                                      |
| `RELAY_SNI`         | `agent.py`    | `"relay"`                      | Must match a SAN on the relay cert.                  |
| `POOL_SIZE`         | `agent.py`    | `8`                            | 4–16 is the useful range.                            |
| `CONNECT_TIMEOUT`   | `agent.py`    | `30.0`                         | Time allowed to dial the target host.                |
| `MAX_BACKOFF`       | `agent.py`    | `30.0`                         | Cap on agent reconnect backoff.                      |
| `AGENT_CERT/KEY`    | `agent.py`    | `certs/agent-1234.{crt,key}`   | mTLS material; CN encodes tenant id.                 |
| `RELAY_CA`          | `agent.py`    | `certs/ca.crt`                 | CA used to verify the relay's cert.                  |
| `RELAY_CERT/KEY`    | `relay.py`    | `certs/relay.{crt,key}`        | mTLS material.                                       |
| `AGENT_CA`          | `relay.py`    | `certs/ca.crt`                 | CA used to verify agent client certs.                |
| `USERNAME`          | `socks5.py`   | `"admin"`                      | SOCKS5 username (always this).                       |
| `CHUNK`             | `protocol.py` | `4096`                         | Socket-level recv chunk for client/target traffic.   |
| `INITIAL_WINDOW`    | `protocol.py` | `1 << 20` (1 MiB)              | Per-stream HTTP/2 receive window.                    |
| `CONN_WINDOW_BUMP`  | `protocol.py` | `16 << 20` (16 MiB)            | Connection-level recv window bump.                   |
| `PING_INTERVAL`     | `protocol.py` | `30.0`                         | Idle keepalive cadence + ack timeout.                |

## Testing

```bash
.venv/bin/python -m pytest tests/ -v
# 43 tests, ~10s on a laptop
```

The suite spawns relay + agent in-process on ephemeral ports and drives them
via SOCKS5. It's self-contained: no real ports above 1024 stay bound, no
certs on disk outside the tmpdir, no test relies on Internet.

Static checks (both should be clean except baseline `E402`):

```bash
uvx ty check .
uvx ruff check .
```

`E402 Module level import not at top of file` is intentional — every entry
point must call `gevent.monkey.patch_all()` before any other import.

## Known limitations

- **`:5555` is plaintext.** Stock SOCKS5 clients don't speak TLS to the
  proxy. Bind to `127.0.0.1` and reach it via SSH/WireGuard/Tailscale, or
  put `stunnel` on the client host.
- **Tenant id = SOCKS5 password.** Not a cryptographic secret on the client
  hop. Anyone reaching `:5555` who knows or guesses a tenant id can route
  traffic through that tenant's agent.
- **No rate limiting.** Anyone reaching `:5555` can attempt unlimited auths.
- **Single relay process.** Streams are pinned to whichever relay instance
  the agent connected to. Multi-relay would need a pub/sub layer
  (Redis/NATS) for agent discovery.
- **No CRL/OCSP.** Revoking a leaked agent cert means rotating the CA.
  Acceptable for a small operator set.
- **No metrics or structured logging.** stdlib `logging` to stdout. For
  production, add `prometheus_client` and switch to `structlog` or
  `python-json-logger`.
