"""Describe a captured TCP handshake by its shape: who spoke, how fast, how it ended.

This module knows nothing about the application protocol. It answers the
questions that are only visible on the wire:

  * did the server speak first, or did the client have to?
  * how long after the SYN-ACK did the first server byte arrive?
  * did the client send anything before the server did?
  * did the peer close (FIN) or reset (RST), and after which exchange?
  * was this connection even captured from its SYN (ours) or mid-stream (not)?

Interpreting *what* the reply means is the caller's job: pass ``classify`` and
it can name the exchange (protocol version, verdict, payload kind) for one
connection. That keeps this module reusable for any line protocol and keeps
protocol details out of the generic tool.

Usage:
    tcpshape profile capture.pcap [capture2.pcapng ...] [--port N] [--json out]
"""

from __future__ import annotations

import argparse
import json
import sys
import warnings
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from .reader import CaptureError, CaptureWarning, Connection, collect_connections

# A classifier receives one connection and returns a short label for it, or
# None when it has nothing to add. It must not raise; failures are ignored.
Classifier = Callable[[Connection], "str | None"]


def _ms(later: float | None, earlier: float | None) -> float | None:
    if later is None or earlier is None:
        return None
    return round((later - earlier) * 1000.0, 1)


def _ordered_ms(later: float | None, earlier: float | None) -> float | None:
    """Like :func:`_ms`, but reversed timestamps read as unknown.

    A SYN-ACK seen before its SYN is a capture artifact (frames out of order),
    not a negative connect time.
    """
    if later is None or earlier is None or later < earlier:
        return None
    return round((later - earlier) * 1000.0, 1)


@dataclass(slots=True)
class Exchange:
    """One connection, described in timing/shape terms (protocol-agnostic)."""

    server: str
    client_port: int
    syn_seen: bool
    connect_ms: float | None  # first observed SYN -> first observed SYN-ACK
    first_speaker: str  # "server" | "client" | "silent"
    hello_ms: float | None  # SYN-ACK -> first server byte (not SYN)
    probe_ms: float | None  # SYN -> first client byte
    probe_before_hello: bool
    close: str | None  # "fin" | "rst" | None
    verdict: str
    bytes_client: int
    bytes_server: int
    finding: str | None = None  # whatever the classifier said


def profile_connection(
    conn: Connection,
    classify: Classifier | None = None,
    greeting_size: int = 0,
) -> Exchange:
    """Summarise one connection. Pure function of the captured segments.

    ``greeting_size`` is how many bytes the protocol's fixed greeting occupies
    (0 when it has none or the caller does not know): it is what separates
    "the server only greeted me" from "the server replied". Application
    knowledge such as that belongs to the caller, which is why it is a
    parameter and not something this module guesses.
    """
    first_client = conn.first_client_payload
    first_server = conn.first_server_payload
    close = conn.close_ts
    syn_seen = conn.syn_ts is not None and not conn.client_inferred

    if first_server is None and first_client is None:
        speaker = "silent"
    elif first_server is None:
        speaker = "client"
    elif first_client is None or first_server.ts <= first_client.ts:
        speaker = "server"
    else:
        speaker = "client"

    probe_before_hello = (
        first_client is not None
        and first_server is not None
        and first_client.ts < first_server.ts
    )

    bytes_client = sum(len(s.payload) for s in conn.payloads(True))
    bytes_server = sum(len(s.payload) for s in conn.payloads(False))

    if not syn_seen:
        # Started before the capture began: timings describe the middle of a
        # session, not a handshake. Only the payload/close facts are meaningful.
        verdict = "mid_stream"
    elif speaker == "silent":
        verdict = "silent" if close is None else f"silent_{close[1]}"
    elif probe_before_hello:
        verdict = "greeted_after_client"
    elif speaker == "client":
        verdict = "client_first" if close is None else "client_first_closed"
    elif bytes_server > greeting_size:
        # The server did more than greet, whether or not it closed afterwards:
        # a completed exchange ending in a clean FIN is not a hang-up.
        verdict = "greeted_and_replied"
    elif close is not None:
        verdict = f"greeted_then_{close[1]}"
    else:
        verdict = "greeted_then_silent"

    finding = None
    if classify is not None:
        try:
            finding = classify(conn)
        except Exception:  # a classifier must never break the report
            finding = None

    return Exchange(
        server=f"{conn.server[0]}:{conn.server[1]}",
        client_port=conn.client[1],
        syn_seen=syn_seen,
        connect_ms=_ordered_ms(conn.synack_ts, conn.syn_ts),
        first_speaker=speaker,
        hello_ms=_ms(first_server.ts, conn.synack_ts) if first_server else None,
        probe_ms=_ms(first_client.ts, conn.syn_ts) if first_client else None,
        probe_before_hello=probe_before_hello,
        close=close[1] if close else None,
        verdict=verdict,
        bytes_client=bytes_client,
        bytes_server=bytes_server,
        finding=finding,
    )


COLUMNS = (
    ("server", 26),
    ("cport", 6),
    ("syn", 4),
    ("connect_ms", 10),
    ("first", 8),
    ("hello_ms", 9),
    ("probe_ms", 9),
    ("close", 5),
    ("verdict", 22),
    ("finding", 24),
)


def _num(value: float | None) -> str:
    return "-" if value is None else f"{value:.1f}"


def render(exchanges: list[Exchange]) -> str:
    """Align *exchanges* into one row each, in :data:`COLUMNS` order."""
    header = "  ".join(name.ljust(width) for name, width in COLUMNS)
    lines = [header, "-" * len(header)]
    for e in exchanges:
        values = (
            e.server,
            str(e.client_port),
            "yes" if e.syn_seen else "no",
            _num(e.connect_ms),
            e.first_speaker,
            _num(e.hello_ms),
            _num(e.probe_ms),
            e.close or "-",
            e.verdict,
            e.finding or "-",
        )
        lines.append(
            "  ".join(
                str(v).ljust(width)
                for v, (_, width) in zip(values, COLUMNS, strict=False)
            )
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="tcpshape profile", description=__doc__.splitlines()[0]
    )
    parser.add_argument("captures", nargs="+", help="pcap/pcapng files")
    parser.add_argument(
        "--port", type=int, default=None, help="only conversations on this server port"
    )
    parser.add_argument("--json", dest="json_path", default=None)
    parser.add_argument(
        "--greeting-size",
        type=int,
        default=0,
        help="server bytes that count as a greeting (default: 0, any data counts)",
    )
    args = parser.parse_args(argv)

    exchanges: list[Exchange] = []
    for capture in args.captures:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", CaptureWarning)
            try:
                conns = collect_connections(capture, server_port=args.port)
            except (CaptureError, OSError) as exc:
                print(f"tcpshape profile: {capture}: {exc}", file=sys.stderr)
                return 1
        for w in caught:
            if issubclass(w.category, CaptureWarning):
                print(
                    f"tcpshape profile: warning: {capture}: {w.message}",
                    file=sys.stderr,
                )
        for conn in conns:
            exchanges.append(profile_connection(conn, greeting_size=args.greeting_size))

    if not exchanges:
        print("No TCP connections found.", file=sys.stderr)
        return 1

    print(render(exchanges))
    if args.json_path:
        try:
            Path(args.json_path).write_text(
                json.dumps([asdict(e) for e in exchanges], indent=2), encoding="utf-8"
            )
        except OSError as exc:
            print(f"tcpshape profile: {args.json_path}: {exc}", file=sys.stderr)
            return 1
        print(f"\nWrote {len(exchanges)} exchange(s) to {args.json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
