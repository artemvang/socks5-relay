"""GOAWAY frame: helper unit tests (FakeSock, no live connection)."""

from typing import cast

from h2.errors import ErrorCodes
from hyperframe.frame import Frame, GoAwayFrame

import protocol

from .conftest import build_fake_conn


def _decode_goaway(buf: bytes) -> GoAwayFrame:
    f, body_length = Frame.parse_frame_header(memoryview(buf[:9]))
    assert isinstance(f, GoAwayFrame), f"expected GoAwayFrame, got {type(f).__name__}"
    f.parse_body(memoryview(buf[9 : 9 + body_length]))
    return f


# FakeConn is a duck-typed stand-in for an H2Conn; cast at call sites so ty
# doesn't try to enforce the full Protocol contract on test infrastructure.


def test_h2_goaway_emits_goaway_frame_no_error():
    conn = build_fake_conn()
    protocol.h2_goaway(cast(protocol.H2Conn, conn), error_code=ErrorCodes.NO_ERROR)
    frame = _decode_goaway(bytes(conn.sock.sent))
    assert frame.error_code == int(ErrorCodes.NO_ERROR)


def test_h2_goaway_emits_protocol_error_code():
    conn = build_fake_conn()
    protocol.h2_goaway(cast(protocol.H2Conn, conn), error_code=ErrorCodes.PROTOCOL_ERROR)
    frame = _decode_goaway(bytes(conn.sock.sent))
    assert frame.error_code == int(ErrorCodes.PROTOCOL_ERROR)


def test_h2_goaway_noop_when_conn_dead():
    """If alive is already False, h2_goaway should not write anything."""
    conn = build_fake_conn()
    conn.alive = False
    protocol.h2_goaway(cast(protocol.H2Conn, conn))
    assert bytes(conn.sock.sent) == b""
