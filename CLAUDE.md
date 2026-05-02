# CLAUDE.md

Reverse SOCKS5 tunnel, ngrok-style. Two processes: a public-facing **relay**
that accepts SOCKS5 clients, and an **agent** running behind NAT that maintains
outbound connections to the relay and handles the actual proxying.

The agent ↔ relay channel is **HTTP/2 over mTLS**. Each tunneled session is one
HTTP/2 stream carrying an extended-CONNECT (RFC 8441) request. Built on
[gevent](https://www.gevent.org/) and [h2](https://python-hyper.org/h2/).

## Files

- `relay.py` — public server. Listens for SOCKS5 clients on `:5555` (plaintext)
  and for agent connections on `:5556` (mTLS + HTTP/2). On a SOCKS5 CONNECT, it
  parses the target host/port itself, opens an HTTP/2 stream to a registered
  agent, and proxies bytes. Stateless except for the in-memory agent registry.
  Acts as the **HTTP/2 client** on the agent connection.
- `agent.py` — runs wherever you want traffic to egress from. Maintains a pool
  of N (default 8) outbound TLS+H2 connections to the relay. On each inbound
  CONNECT request (an HTTP/2 stream), dials the target and pumps bytes. Acts as
  the **HTTP/2 server** on each connection.
- `protocol.py` — shared module: TCP socket helpers (`recv_exact`,
  `set_keepalive`, `set_nodelay`), `:authority` formatting, an `H2Conn`
  structural Protocol, and `h2_*` IO helpers (`h2_flush`, `h2_send_data`,
  `h2_ack`, `h2_goaway`, `pinger_loop`). Both relay and agent import from here.
- `gen_certs.sh` — generates a self-signed CA + relay server cert + per-tenant
  agent client cert under `certs/`. Run before first launch.

There is no third "client" component — any SOCKS5 client (curl, browser,
proxychains) connects to the relay directly.

## Wire protocol

The agent ↔ relay TCP connection is wrapped in TLS 1.3 (mTLS, both sides
present certs) with **ALPN `h2`**. After the TLS handshake, both sides run
HTTP/2.

**Roles are inverted from typical "dialer = HTTP/2 client":**

- The agent dials the TCP connection and acts as the HTTP/2 **server**.
- The relay accepts the TCP connection and acts as the HTTP/2 **client**.

This is what lets the public-facing relay initiate tunneled streams toward an
agent sitting behind NAT.

### Per-stream flow

1. SOCKS5 client connects to relay :5555. Relay does SOCKS5 user/pass auth
   (password = tenant id) and parses the SOCKS5 CONNECT request to extract the
   target host/port.
2. Relay picks a registered agent for that tenant (round-robin) and opens a
   new HTTP/2 stream with extended CONNECT pseudo-headers:
   ```
   :method = CONNECT
   :scheme = https
   :path = /
   :authority = <target_host>:<target_port>
   :protocol = bytestream
   ```
3. Agent receives `RequestReceived`, dials the target, replies with `:status
   200` (or `:status 502`/`400` on failure).
4. After 200, the stream body is just bytes — bidirectional pump between SOCKS
   client socket ↔ HTTP/2 stream ↔ remote target socket. h2 handles framing
   and flow control.
5. Either side closes by sending `END_STREAM` (clean) or `RST_STREAM` (cancel).

### Why extended CONNECT, not classic CONNECT

The `h2` library rejects classic CONNECT (RFC 7540 §8.3) because it requires
`:scheme` and `:path` even with `:method=CONNECT`. We use extended CONNECT
(RFC 8441) with a private `:protocol=bytestream` marker. The agent enables
`SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` so the relay can send extended CONNECT
requests.

### h2 configuration

Both sides set on init:
- `INITIAL_WINDOW_SIZE = 1 MiB` (per-stream recv window — default is 64 KiB-1).
- Connection-level recv window bumped by `+16 MiB` via
  `increment_flow_control_window`.
- Relay (client): `ENABLE_PUSH = 0` (we never want server push).
- Agent (server): `ENABLE_CONNECT_PROTOCOL = 1`.
- `header_encoding = "utf-8"` so events expose headers as strings.

### h2 events handled

| Event | Side | Action |
|---|---|---|
| `RequestReceived` | agent | Spawn `stream_handler` for the new CONNECT |
| `ResponseReceived` | relay | Read `:status`; signal SOCKS5 response |
| `DataReceived` | both | Push `(data, flow_controlled_length)` onto stream inbox |
| `StreamEnded` | both | Inbox EOF marker (`None`); pumps drain and exit |
| `StreamReset` | both | Pop stream, kill handler, EOF marker |
| `WindowUpdated` | both | Pulse `flow_event` to wake stalled writers |
| `RemoteSettingsChanged` | both | Same as `WindowUpdated` (peer may have raised `INITIAL_WINDOW_SIZE`, growing all live send windows) |
| `PushedStreamReceived` | relay | Defensively reset (push is disabled, but reject any anyway) |
| `PingAckReceived` | both | Clear `conn.pending_ping` (idle keepalive) |
| `ConnectionTerminated` | both | Set `conn.alive = False`; reader exits |

Inbound PINGs are auto-ACKed by h2 internally; the corresponding `PingReceived`
event is ignored. `TrailersReceived`, `InformationalResponseReceived`,
`SettingsAcknowledged`, `PriorityUpdated`, `AlternativeServiceAvailable`,
`UnknownFrameReceived` are also ignored — either structurally impossible in
our protocol or already handled correctly inside h2.

### Idle keepalive (PING)

`pinger_loop` (in `protocol.py`) is spawned per connection on both sides:

- Sends one PING every `PING_INTERVAL` (30s).
- Stamps the 8-byte payload with `time.monotonic()`.
- Stores the timestamp in `conn.pending_ping`. The reader clears it on
  `PingAckReceived`.
- If the next interval fires and `pending_ping` is still the same timestamp →
  treat the peer as dead: set `conn.alive = False`, `socket.shutdown(SHUT_RDWR)`.
- The reader's `recv` returns EOF on the shutdown socket → reader exits → the
  per-conn cleanup path runs, supervisor reconnects.

Application-level liveness, on top of TCP keepalive. Catches wedged peer
processes whose kernel still ACKs TCP segments.

### Graceful shutdown (GOAWAY)

Both `main()` functions catch `KeyboardInterrupt`:

1. Stop accepting new connections (`stop_accepting()` on relay, `stop` event on
   agent — does **not** call `stop()`, which would kill child handlers
   immediately).
2. Iterate live connections, call `h2_goaway(conn)` (sends GOAWAY with
   `error_code=0`, `last_stream_id` set automatically by h2).
3. `gevent.sleep(2)` to let in-flight streams drain.
4. Exit the `with` block, which calls `server.stop()` and forcibly closes any
   stragglers.

`h2_goaway(conn, ErrorCodes.PROTOCOL_ERROR)` is also called from the reader
loop's `except ProtocolError` arm, so a peer that sends garbage gets a reason
in the GOAWAY before the socket closes.

## Auth

Two layers:

1. **Agent ↔ relay (port 5556): mTLS.** Both ends present X.509 certs signed by
   the same CA (`certs/ca.crt`). The relay reads the agent's certificate
   subject CN and uses it as the **tenant id**. There is no token-as-secret on
   this hop; the cert IS the credential.

2. **SOCKS5 client ↔ relay (port 5555): plaintext SOCKS5 user/pass.** Username
   is hardcoded `admin`; password is the tenant id. The password is **not** a
   cryptographic secret — it just routes the client to the right agent's
   registration. The plaintext :5555 listener should be bound to localhost in
   production and exposed via SSH/WireGuard/Tailscale.

Tenant routing: when a SOCKS5 client connects with password `X`, the relay
picks a live agent whose cert CN is `X`. Generate one agent cert per tenant.

## Connection pool

Each agent process opens `POOL_SIZE` (default 8) independent mTLS+H2 connections
to the relay. The relay sees them as N independent `AgentConn` entries (all
with the same tenant id from the cert CN) and round-robins new streams across
them.

This is the cheap mitigation for head-of-line blocking on a single TCP
connection (a stalled `sendall` only blocks ~1/N of in-flight streams). HTTP/2
already gives per-stream flow control, so this is mostly about TCP-level
parallelism.

Each pool slot is supervised independently — one slot reconnecting with
backoff doesn't affect the others.

## Critical invariants

**Monkey-patch first.** All three Python files start with:
```python
from gevent import monkey
monkey.patch_all()
```
Anything imported before this line gets the unpatched stdlib socket and will
deadlock the gevent hub. New files: this goes at the top, suppress the
inevitable `E402` from ruff (project baseline accepts it).

**Per-connection write lock around all h2 mutations.** Every call to
`conn.h2.<anything>` plus `conn.h2.data_to_send()` plus `conn.sock.sendall(...)`
is held under `conn.write_lock` (an `gevent.lock.RLock`). Without this:

- Two greenlets calling `send_data` interleave — h2's internal state machine
  corrupts.
- Even if h2 state is correct, `gevent.sock.sendall` yields mid-call when the
  kernel send buffer fills; two greenlets writing concurrently can interleave
  bytes on the wire and desync the peer's HPACK decoder.

The shared helpers (`h2_flush`, `h2_send_data`, `h2_ack`, `h2_goaway`) all
acquire the lock for you. Don't call h2 methods directly without it.

**Single reader per connection.** Only `reader_loop` calls `conn.sock.recv()`
and `conn.h2.receive_data()`. Per-stream greenlets read from
`Stream.inbox` (a `gevent.queue.Queue`), not from the underlying socket.

**TCP_NODELAY + TCP keepalive on every long-lived socket.** Agent ↔ relay,
client ↔ relay, agent ↔ target — all call `set_keepalive(sock)` and
`set_nodelay(sock)` immediately after creation. Without keepalive, dead-peer
detection falls back to the 2-hour Linux default. Without `TCP_NODELAY`,
small h2 frames batch under Nagle's algorithm and add up to 200ms of extra
latency per pipeline stage.

**Flow control: clear-then-recheck-then-wait pattern.** `h2_send_data` waits on
`conn.flow_event` when the local window is exhausted. The reader pulses
`flow_event.set()` on `WindowUpdated` and `RemoteSettingsChanged` events.
Writers do `event.clear() → recheck window → event.wait()` to avoid losing a
wakeup that arrived between clearing and waiting. Don't simplify this loop.

## Concurrency model

One greenlet per role, no thread pools.

- **Relay**:
  - Two `StreamServer` accept loops (one greenlet per accept).
  - Per agent connection: one `reader_loop` greenlet that demuxes h2 events; one
    `pinger_loop` greenlet for idle keepalive.
  - Per SOCKS5 client: two pump greenlets (`client_to_agent`, `agent_to_client`)
    plus the original handler greenlet that waits for either to exit (or
    `agent.dead`) and then resets the stream.

- **Agent**:
  - `POOL_SIZE` supervisor greenlets, one per pool slot.
  - Each slot has a `reader_loop` greenlet and a `pinger_loop` greenlet.
  - Per inbound CONNECT: one `stream_handler` greenlet, which spawns two pumps
    (`stream_to_remote`, `remote_to_stream`) and waits for either to finish
    before resetting the stream and closing the target socket.

Cancellation uses `gevent.killall(..., block=True)`. `block=True` matters —
without it, killed greenlets may still be unwinding when surrounding code
proceeds to close sockets, producing "operation on closed fd" noise.

## Running

### One-time setup

```bash
# Generate test certs (CA, relay cert, agent cert with CN = "1234").
./gen_certs.sh

# Install dependencies
uv sync
```

For multi-tenant: `./gen_certs.sh <tenant_id>` generates an agent cert with
that CN (re-uses the existing CA + relay cert).

### Run

```bash
# Relay (public side)
uv run relay.py

# Agent (NAT side)
uv run agent.py

# SOCKS5 client (any host)
curl -x socks5h://admin:1234@localhost:5555 https://example.com
```

`socks5h://` exercises the domain-name (`atyp=0x03`) path; plain `socks5://`
hits the IPv4 (`atyp=0x01`) path. IPv6 (`atyp=0x04`) is supported by the
relay's CONNECT parser; depends on whether the SOCKS client sends it.

## Configuration

All knobs are module-level constants; no config file or env vars yet.

| Constant | Where | Default | Notes |
|---|---|---|---|
| `RELAY_HOST` / `RELAY_PORT` | agent.py | `localhost:5556` | Relay address the agent dials. |
| `RELAY_SNI` | agent.py | `"relay"` | Server name used for cert verification (must match SAN on relay cert). |
| `POOL_SIZE` | agent.py | `8` | 4–16 is the useful range. |
| `CONNECT_TIMEOUT` | agent.py | 30s | Time allowed to dial the target host. |
| `MAX_BACKOFF` | agent.py | 30s | Cap on agent reconnect backoff. |
| `AGENT_CERT` / `AGENT_KEY` | agent.py | `certs/agent-1234.{crt,key}` | mTLS material. CN encodes tenant id. |
| `RELAY_CA` | agent.py | `certs/ca.crt` | CA the agent uses to verify the relay's cert. |
| `RELAY_CERT` / `RELAY_KEY` | relay.py | `certs/relay.{crt,key}` | mTLS material. |
| `AGENT_CA` | relay.py | `certs/ca.crt` | CA used to verify agent client certs. |
| `USERNAME` | relay.py | `"admin"` | SOCKS5 username (always this). |
| `CHUNK` | protocol.py | 4096 | Socket-level recv chunk for client/target traffic. |
| `INITIAL_WINDOW` | protocol.py | 1 MiB | Per-stream HTTP/2 receive window. |
| `CONN_WINDOW_BUMP` | protocol.py | 16 MiB | Connection-level recv window bump. |
| `PING_INTERVAL` | protocol.py | 30s | Idle keepalive cadence + ack timeout. |

## Testing

The project has a pytest suite under `tests/` that spawns relay + agent
in-process on ephemeral ports and drives them via SOCKS5. It also has unit
tests for the SOCKS5 parser and the `protocol.py` helpers.

```bash
.venv/bin/python -m pytest tests/ -v
# 43 tests, ~10s on a laptop
```

Layout:

- `tests/conftest.py` — shared fixtures.
  - `certs_dir`: session-scoped, generates a CA + relay + agent cert into a
    tmpdir (calls `openssl` directly; no shell script needed).
  - `echo_server`: starts a minimal TCP echo server on an ephemeral port for
    e2e tests to bounce bytes off.
  - `relay_agent`: overrides cert paths and host/port on the `relay` and
    `agent` modules, spawns relay listeners + agent supervisors in-process,
    waits for at least one slot to register, yields a dict with keys
    `socks_port`, `tenant`, and `registry`. Tears down with GOAWAY + drain on
    exit.
- `tests/test_protocol.py` — unit tests for `recv_exact`, `authority_for`,
  `parse_authority`, `set_keepalive`, `set_nodelay`.
- `tests/test_socks.py` — unit tests for `socks_auth` and `socks_parse_connect`
  driven through `socket.socketpair()`. Verifies replies sent back to the
  client (`0x05 0x02 0x01 0x00` etc.).
- `tests/test_e2e.py` — full SOCKS5 → relay → agent → echo round-trips.
  Covers happy path, large transfer (1 MiB through h2 flow control),
  20 concurrent streams, unknown tenant, unreachable target, half-close,
  bad username, garbage greetings.
- `tests/test_goaway.py` — GOAWAY frame coverage. Unit tests use hyperframe to
  decode the wire bytes and assert error codes (`NO_ERROR`, `PROTOCOL_ERROR`).
  Integration tests use the fixture's exposed `registry` to send GOAWAY in
  both directions (agent → relay and relay → agent), verifying deregistration
  by object identity (count is fooled by the supervisor's quick reconnect),
  reconnection with fresh `AgentConn` objects, and isolation (GOAWAY on one
  slot doesn't trip others).

The suite is self-contained: no real ports above 1024 stay bound, no certs on
disk outside the tmpdir, no test relies on Internet.

### Static checks

Run before committing — both should be clean:

```bash
uvx ty check .       # type-checker; expected output: "All checks passed!"
uvx ruff check .     # linter; expected: only E402 errors (intentional, see below)
```

The `E402 Module level import not at top of file` errors are baseline-accepted
because every entry point must do `monkey.patch_all()` before any other
imports.

### Manual smoke test

```bash
# Terminal 1: relay
uv run relay.py

# Terminal 2: agent
uv run agent.py

# Terminal 3: probe the tunnel
curl -s -o /dev/null -w '%{http_code}\n' \
  -x socks5h://admin:1234@localhost:5555 https://example.com
# expected: 200
```

### Path coverage

Each SOCKS5 atyp variant exercises a different parser branch on the relay:

```bash
# atyp=0x03 (domain): default for socks5h://
curl -x socks5h://admin:1234@localhost:5555 https://example.com

# atyp=0x01 (IPv4 literal): use socks5:// without the 'h'
curl -x socks5://admin:1234@localhost:5555 http://1.1.1.1

# atyp=0x04 (IPv6 literal): bracket-notation
curl -x 'socks5h://admin:1234@localhost:5555' 'http://[::1]:80'
```

### Concurrency

```bash
seq 100 | xargs -P 100 -I{} curl -s -o /dev/null \
  -w '%{http_code}\n' \
  -x socks5h://admin:1234@localhost:5555 https://example.com \
  | sort | uniq -c
# expected: 100 × 200
```

Relay log will show stream IDs growing monotonically (1, 3, 5, ...) and
distributed across pool slots.

### Throughput / windowing

```bash
curl -s -o /dev/null -w 'speed=%{speed_download}\n' \
  -x socks5h://admin:1234@localhost:5555 \
  'https://speed.cloudflare.com/__down?bytes=10485760'
# expected: ~5–10 MB/s on localhost (latency-dominated; raise INITIAL_WINDOW
# if you want more on a long-fat-pipe network)
```

### mTLS rejection probes

A client without a valid cert should be rejected at the TLS handshake:

```bash
# No client cert: server should send "certificate required" alert
echo q | openssl s_client -connect localhost:5556 \
  -CAfile certs/ca.crt -servername relay 2>&1 | grep -i certificate

# Cert from a different CA: server should send "unknown ca" alert
# (generate a rogue CA + leaf, present them with -cert/-key)
```

### Graceful shutdown

```bash
# Find the actual python relay PID (the shell wrapper has a different one)
RELAY_PID=$(pgrep -f "\.venv/bin/python relay\.py" | head -1)

# SIGINT and watch logs
kill -INT "$RELAY_PID"
# expected on relay: "graceful shutdown: stop accept, GOAWAY agents, drain"
# expected on agent: "slot=N reader exit: ..." then reconnect attempts
```

### Extending the test suite

When adding tests, follow the existing fixture structure:

- For SOCKS5 / parser tests: drive `socks_auth` and `socks_parse_connect` over
  a `socket.socketpair()` (see `tests/test_socks.py` for the pattern). Keep
  the client side of the pair open while the relay code sends back replies —
  closing it early on macOS triggers `BrokenPipeError` inside the helper.
- For e2e: depend on the `relay_agent` and `echo_server` fixtures and use the
  `_socks5_open` helper in `tests/test_e2e.py`.
- Tests that need different cert/tenant material can build their own with the
  `_gen_certs` helper in `conftest.py`.
- Module-level constants on `relay`/`agent` are typed (`str`, `int`, `float`)
  so tests can rebind them without `Literal[...]` type errors.

`pytest-gevent` is **not** required — `conftest.py` calls `monkey.patch_all()`
at the top, which is enough to make stdlib I/O cooperative for the rest of the
test process.

## Known limitations

**SOCKS5 listener (:5555) is plaintext.** Stock SOCKS5 clients (curl,
browsers) don't speak TLS to the proxy. Bind `:5555` to `127.0.0.1` and expose
via SSH/WireGuard/Tailscale, or run a `stunnel` adapter on the client host.

**Tenant id = SOCKS5 password.** It's not a cryptographic secret on the
client-side hop. Anyone who can reach `:5555` and learns the tenant id (or
guesses one) can route traffic through that tenant's agent. mTLS only protects
the agent ↔ relay side.

**No rate limiting.** Anyone who can reach `:5555` can attempt unlimited auths.

**Single relay process, no horizontal scaling.** Streams are pinned to whichever
relay instance the agent connected to. Multi-relay would need a pub/sub layer
(Redis/NATS) for agent discovery, which is a much bigger project.

**No CRL/OCSP.** Revoking a leaked agent cert means rotating the CA or adding
explicit verification flags. Acceptable for a small operator set.

**No metrics or structured logging.** stdlib `logging` to stdout. For
production, add `prometheus_client` and switch to `structlog` or
`python-json-logger`.

## Code conventions

- Code follows principles of Data Oriented Programming. Pure data dataclasses
  (`@dt.dataclass(slots=True)` on hot ones); behaviour lives in module-level
  functions that take the data as the first argument.
- Type annotations everywhere, PEP 604 syntax (`X | Y`, not `Optional[X]`).
- No `typing.Any` in shared code. Cross-module abstractions use `typing.Protocol`
  (e.g. `protocol.H2Conn`) so concrete dataclasses on each side stay specific.
- `gevent.lock.RLock`, never `threading.Lock` — even though `monkey.patch_all`
  patches `threading.Lock` to be gevent-aware, using `gevent.lock` directly
  makes the intent explicit and avoids surprises if patching ever fails.
- `gevent.queue.Queue`, not `queue.Queue`, for the same reason.
- Bare `except:` is forbidden. Catch specific subclasses (`OSError`,
  `H2Error`, `ProtocolError`); `except Exception:` only with logging in
  supervisor-level code.
- HTTP/2 writes always go through `h2_send_data` / `h2_ack` / `h2_flush` /
  `h2_goaway` — they hold the per-conn write lock for you. Never call
  `conn.h2.<...>` plus `conn.sock.sendall` outside that lock.
- `recv_exact` for any read with a known length on raw sockets (SOCKS5
  parsing). For h2 traffic, the reader loop's `sock.recv(65536)` is the only
  path.
- New long-lived sockets get `set_keepalive(sock)` AND `set_nodelay(sock)`
  immediately after creation.
- Match-statement event dispatch (`_dispatch`) preferred over isinstance
  chains. Add new event handlers by adding cases.

## Debugging

**Sessions hang and you see "no agent for tenant" repeatedly:** the agent's
pool slots are wedged or the cert CN doesn't match the SOCKS5 password. Check
`ss -tnp | grep 5556` (Linux) or `lsof -i:5556` (macOS) for established
connections. If they're up but no traffic, an inbox queue is starved or
flow_event isn't being pulsed. Check the reader_loop's match arms.

**Rapid agent connect/disconnect cycle:** TLS handshake or h2 init failing.
Look for SSL errors in the relay log. Most likely causes: cert path wrong,
ALPN mismatch (peer not advertising `h2`), or `RELAY_SNI` doesn't match the
SAN on the relay cert.

**Streams hang mid-transfer:** flow control bug. Check that `h2_ack` is being
called on the consume path (after `client_sock.sendall` / `remote.sendall`)
with the original `flow_controlled_length`, not `len(data)` (h2 counts padding).

**Everything just stops with no error:** a blocking C extension somewhere
isn't releasing the GIL / not gevent-aware. Set
`gevent.config.monitor_thread = True` at startup; it'll log greenlets that
block the hub for too long and tell you which call is the culprit.

**`uvx ty check` or `uvx ruff check` start producing many errors after a
change:** fix them. Both should be clean (modulo the baseline E402s from
`monkey.patch_all` ordering).

## When extending

- New connector / dependency: it's gevent, so blocking C extensions are the
  enemy. Vet any new dependency with `gevent.config.monitor_thread = True`
  under load before merging.
- New h2 event to handle: add a `case` arm to `_dispatch` in the relevant side.
  The list of unhandled-on-purpose events is in the "h2 events handled" table —
  consult it before deciding to add or skip.
- New per-conn state field that the protocol-level helpers need to read: add it
  to both concrete `Conn`/`AgentConn` AND to `protocol.H2Conn` (use `@property`
  for covariant fields, e.g. `streams` whose value type differs between sides).
