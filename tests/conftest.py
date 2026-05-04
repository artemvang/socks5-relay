"""Shared pytest fixtures.

monkey.patch_all() runs at the very top so any imports below — pytest plugins,
gevent's own modules, project code — bind to the cooperative socket/threading.
"""

from gevent import monkey

monkey.patch_all()

import socket
import subprocess
import sys
import time
from pathlib import Path

import gevent
import gevent.event
import gevent.server
import pytest

# Make the project root importable so test files can do `import relay`, etc.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import agent  # noqa: E402
import protocol  # noqa: E402
import relay  # noqa: E402


def _alloc_port() -> int:
    """Bind to port 0 and return the OS-chosen ephemeral port."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _run(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True, capture_output=True)


def _gen_certs(out: Path, tenant: str = "1234") -> None:
    """Generate a self-signed CA, relay server cert (CN=relay, SAN=localhost,127.0.0.1),
    and an agent client cert (CN=tenant) into ``out``."""
    days = "1"

    _run(["openssl", "genrsa", "-out", str(out / "ca.key"), "2048"])
    _run([
        "openssl", "req", "-x509", "-new", "-nodes",
        "-key", str(out / "ca.key"), "-sha256", "-days", days,
        "-subj", "/CN=test-ca", "-out", str(out / "ca.crt"),
    ])

    _run(["openssl", "genrsa", "-out", str(out / "relay.key"), "2048"])
    _run([
        "openssl", "req", "-new", "-key", str(out / "relay.key"),
        "-subj", "/CN=relay", "-out", str(out / "relay.csr"),
    ])
    (out / "relay.ext").write_text(
        "subjectAltName = DNS:relay,DNS:localhost,IP:127.0.0.1\n"
        "extendedKeyUsage = serverAuth\n"
    )
    _run([
        "openssl", "x509", "-req", "-in", str(out / "relay.csr"),
        "-CA", str(out / "ca.crt"), "-CAkey", str(out / "ca.key"),
        "-CAcreateserial",
        "-out", str(out / "relay.crt"), "-days", days, "-sha256",
        "-extfile", str(out / "relay.ext"),
    ])

    ac = out / f"agent-{tenant}.crt"
    ak = out / f"agent-{tenant}.key"
    _run(["openssl", "genrsa", "-out", str(ak), "2048"])
    _run([
        "openssl", "req", "-new", "-key", str(ak),
        "-subj", f"/CN={tenant}", "-out", str(out / f"agent-{tenant}.csr"),
    ])
    (out / f"agent-{tenant}.ext").write_text("extendedKeyUsage = clientAuth\n")
    _run([
        "openssl", "x509", "-req", "-in", str(out / f"agent-{tenant}.csr"),
        "-CA", str(out / "ca.crt"), "-CAkey", str(out / "ca.key"),
        "-CAcreateserial",
        "-out", str(ac), "-days", days, "-sha256",
        "-extfile", str(out / f"agent-{tenant}.ext"),
    ])


@pytest.fixture(scope="session")
def certs_dir(tmp_path_factory):
    """Session-scoped TLS material — re-used across tests; openssl is slow."""
    d = tmp_path_factory.mktemp("certs")
    _gen_certs(d, tenant="1234")
    return d


@pytest.fixture
def echo_server():
    """Minimal byte-echo TCP server on an ephemeral port."""

    def handle(sock: socket.socket, _addr: tuple[str, int]) -> None:
        try:
            while True:
                data = sock.recv(8192)
                if not data:
                    return
                sock.sendall(data)
        except OSError:
            return

    srv = gevent.server.StreamServer(("127.0.0.1", 0), handle)
    srv.start()
    yield ("127.0.0.1", srv.server_port)
    srv.stop()


@pytest.fixture
def relay_agent(certs_dir):
    """Spawn relay + agent in-process on ephemeral ports.

    Yields ``{"socks_port": int, "tenant": str}``.
    """
    relay.RELAY_CERT = str(certs_dir / "relay.crt")
    relay.RELAY_KEY = str(certs_dir / "relay.key")
    relay.AGENT_CA = str(certs_dir / "ca.crt")

    agent.AGENT_CERT = str(certs_dir / "agent-1234.crt")
    agent.AGENT_KEY = str(certs_dir / "agent-1234.key")
    agent.RELAY_CA = str(certs_dir / "ca.crt")
    agent.POOL_SIZE = 2
    agent.MAX_BACKOFF = 1.0

    reg = relay.Registry()
    agent_ssl = relay.make_server_ssl_context()

    socks_port = _alloc_port()
    relay_port = _alloc_port()

    socks_srv = gevent.server.StreamServer(
        ("127.0.0.1", socks_port), lambda s, a: relay.handle_socks(reg, s, a)
    )
    agent_srv = gevent.server.StreamServer(
        ("127.0.0.1", relay_port),
        lambda s, a: relay.handle_agent(reg, s, a),
        ssl_context=agent_ssl,
    )
    socks_srv.start()
    agent_srv.start()

    agent.RELAY_HOST = "127.0.0.1"
    agent.RELAY_PORT = relay_port

    stop = gevent.event.Event()
    ctx = agent.make_client_ssl_context()
    supervisors = [
        gevent.spawn(agent.slot_supervisor, i, ctx, stop)
        for i in range(agent.POOL_SIZE)
    ]

    deadline = time.monotonic() + 5
    registered = False
    while time.monotonic() < deadline:
        with reg.lock:
            if any(reg.agents.values()):
                registered = True
                break
        gevent.sleep(0.05)
    if not registered:
        raise RuntimeError("agent never registered with relay")

    yield {"socks_port": socks_port, "tenant": "1234", "registry": reg}

    # Teardown: GOAWAY each agent conn, brief drain, kill servers + supervisors.
    stop.set()
    for c in list(agent.LIVE_CONNS.values()):
        protocol.h2_goaway(c)
    socks_srv.stop_accepting()
    agent_srv.stop_accepting()
    gevent.sleep(0.3)
    socks_srv.stop()
    agent_srv.stop()
    gevent.killall(supervisors, block=True, timeout=2)
