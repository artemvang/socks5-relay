"""GOAWAY: integration via live relay/agent fixture (object-identity assertions)."""

import time

import gevent

import agent
import protocol


def _wait(predicate, timeout: float = 5.0, interval: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        gevent.sleep(interval)
    return False


def test_agent_goaway_deregisters_at_relay(relay_agent):
    """Agent → relay GOAWAY: relay's AgentConn deregisters from the Registry.

    We track object identity rather than count because the agent's supervisor
    reconnects quickly (1s backoff) and refills the registry with new objects.
    """
    reg = relay_agent["registry"]
    tenant = relay_agent["tenant"]

    with reg.lock:
        original = list(reg.agents.get(tenant, []))
    assert original

    one_agent_conn = next(iter(agent.LIVE_CONNS.values()))
    protocol.h2_goaway(one_agent_conn)

    def some_original_dropped() -> bool:
        with reg.lock:
            current = reg.agents.get(tenant, [])
        return any(c not in current for c in original)

    assert _wait(some_original_dropped, timeout=5), \
        "relay never deregistered the original AgentConn"


def test_relay_goaway_marks_agent_alive_false(relay_agent):
    """Relay → agent GOAWAY: the targeted agent-side Conn flips alive=False."""
    reg = relay_agent["registry"]
    tenant = relay_agent["tenant"]

    with reg.lock:
        relay_conn = reg.agents[tenant][0]

    initial_agent_conns = list(agent.LIVE_CONNS.values())
    assert initial_agent_conns

    protocol.h2_goaway(relay_conn)

    def some_original_died() -> bool:
        return any(not c.alive for c in initial_agent_conns)

    assert _wait(some_original_died, timeout=5), \
        "no original agent Conn flipped alive=False"


def test_goaway_triggers_agent_reconnect(relay_agent):
    """After GOAWAY drops every existing AgentConn, supervisors reconnect with fresh ones."""
    reg = relay_agent["registry"]
    tenant = relay_agent["tenant"]

    with reg.lock:
        before = list(reg.agents.get(tenant, []))
    assert before, "no agents registered initially"

    for c in before:
        protocol.h2_goaway(c)

    def all_originals_dropped() -> bool:
        with reg.lock:
            current = reg.agents.get(tenant, [])
        return all(c not in current for c in before)

    assert _wait(all_originals_dropped, timeout=5)

    def fresh_conn_appeared() -> bool:
        with reg.lock:
            current = reg.agents.get(tenant, [])
        return any(c not in before for c in current)

    assert _wait(fresh_conn_appeared, timeout=10), "no fresh AgentConn after reconnect"


def test_goaway_does_not_break_other_agent_slots(relay_agent):
    """Sending GOAWAY on one slot must not affect the others."""
    reg = relay_agent["registry"]
    tenant = relay_agent["tenant"]

    with reg.lock:
        all_conns = list(reg.agents.get(tenant, []))
    assert len(all_conns) >= 2

    target = all_conns[0]
    survivors = all_conns[1:]
    protocol.h2_goaway(target)

    def target_gone() -> bool:
        with reg.lock:
            return target not in reg.agents.get(tenant, [])

    assert _wait(target_gone, timeout=5)

    with reg.lock:
        current = reg.agents.get(tenant, [])
    for s in survivors:
        assert s in current, "GOAWAY on one slot leaked into another"
        assert s.alive
