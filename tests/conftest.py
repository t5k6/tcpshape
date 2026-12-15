"""Synthetic captures for the tests: no recorded traffic, no real addresses."""

from __future__ import annotations

import pytest
from helpers import ACK, FIN, SYN, client_frame, server_frame


@pytest.fixture
def handshake():
    """A server-first exchange: SYN, SYN-ACK, greeting, client bytes, reply."""

    def build(
        greeting: bytes = bytes(range(16)),
        client_payload: bytes = b"\x01" * 46,
        reply: bytes = b"\x02" * 20,
        close: int | None = FIN,
    ) -> list[tuple[float, bytes]]:
        packets = [
            (0.0, client_frame(SYN, ident=1, seq=1000)),
            (0.02, server_frame(SYN | ACK, ident=2, seq=5000)),
            (0.021, client_frame(ACK, ident=3, seq=1001)),
            (0.05, server_frame(ACK, greeting, ident=4, seq=5001)),
            (0.06, client_frame(ACK, client_payload, ident=5, seq=1001)),
            (0.08, server_frame(ACK, reply, ident=6, seq=5001 + len(greeting))),
        ]
        if close is not None:
            packets.append(
                (
                    0.09,
                    server_frame(
                        close | ACK,
                        ident=7,
                        seq=5001 + len(greeting) + len(reply),
                    ),
                )
            )
        return packets

    return build
