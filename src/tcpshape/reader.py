"""Streaming libpcap / pcapng reader with TCP stream aggregation (stdlib only).

Everything a handshake diagnosis needs — timestamps, TCP flags and payload
bytes — grouped into per-connection streams. No tshark, no scapy, no
dependencies: it runs on boxes where installing wireshark is not an option.

Files are read incrementally (`iter_frames` holds one record or block at a
time; packets are capped at 256 KiB and pcapng blocks at 1 MiB, and a pcapng
section's interface list is also held). `collect_connections` is different:
it retains every matched connection and all of its payload bytes — open or
closed — for the lifetime of the returned list.

Supported input:

* classic libpcap, microsecond and nanosecond variants, both byte orders
* pcapng (SHB / IDB / EPB) as written by tshark, tcpdump and dumpcap

Supported link layers: Ethernet (with VLAN tags), Linux cooked v1 (SLL) and v2
(SLL2), and raw IP. IPv4 + TCP only; everything else is skipped, not guessed at.
"""

from __future__ import annotations

import struct
import warnings
from dataclasses import dataclass, field
from enum import IntFlag
from pathlib import Path
from typing import IO, TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator


class CaptureError(Exception):
    """The file is not a capture this reader understands."""


class CaptureWarning(UserWarning):
    """A non-fatal issue while reading a capture (e.g. a truncated file)."""


MAX_FRAME = 262_144
MAX_BLOCK = 1_048_576
PCAPNG_PACKET_BLOCK = 0x00000002
PCAPNG_SP_BLOCK = 0x00000003


PCAP_MAGICS = {
    0xA1B2C3D4: ("<", 1e-6),
    0xD4C3B2A1: (">", 1e-6),
    0xA1B23C4D: ("<", 1e-9),
    0x4D3CB2A1: (">", 1e-9),
}

PCAPNG_SHB = 0x0A0D0D0A
PCAPNG_IDB = 0x00000001
PCAPNG_EPB = 0x00000006

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228
LINKTYPE_LINUX_SLL2 = 276

# Ethernet protocol numbers that carry an IPv4 payload, possibly behind tags.
ETHERTYPE_IPV4 = 0x0800
VLAN_ETHERTYPES = (0x8100, 0x88A8, 0x9100)


# (ip, port), the two ends of a connection
Endpoint = tuple[str, int]


class Flags(IntFlag):
    """TCP header flags (the ones a handshake diagnosis needs)."""

    FIN = 0x01
    SYN = 0x02
    RST = 0x04
    PSH = 0x08
    ACK = 0x10


@dataclass(slots=True)
class Segment:
    """One directional slice of a TCP connection."""

    ts: float
    from_client: bool
    payload: bytes
    fin: bool = False
    rst: bool = False
    seq: int = 0


@dataclass(slots=True)
class Connection:
    """A single TCP conversation, normalised so ``client`` is the initiator."""

    client: Endpoint
    server: Endpoint
    syn_ts: float | None = None
    synack_ts: float | None = None
    segments: list[Segment] = field(default_factory=list)
    client_inferred: bool = False

    def payloads(self, from_client: bool) -> list[Segment]:
        return [s for s in self.segments if s.from_client is from_client and s.payload]

    @property
    def first_client_payload(self) -> Segment | None:
        return min(self.payloads(True), key=lambda s: s.ts, default=None)

    @property
    def first_server_payload(self) -> Segment | None:
        return min(self.payloads(False), key=lambda s: s.ts, default=None)

    @property
    def close_ts(self) -> tuple[float, str] | None:
        """(timestamp, 'rst'|'fin') of the first teardown, from either side."""
        teardown = min(
            (s for s in self.segments if s.fin or s.rst),
            key=lambda s: s.ts,
            default=None,
        )
        if teardown is None:
            return None
        return teardown.ts, "rst" if teardown.rst else "fin"


@dataclass(slots=True)
class TcpFrame:
    ts: float
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    flags: Flags
    payload: bytes
    seq: int = 0


def _read_n(handle: IO[bytes], size: int) -> bytes:
    """Read up to *size* bytes, looping on short reads. Stop at EOF."""
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = handle.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_exact(handle: IO[bytes], size: int) -> bytes:
    data = _read_n(handle, size)
    if len(data) < size:
        raise CaptureError("truncated capture")
    return data


def _iter_pcap(
    handle: IO[bytes], magic: int, first: bytes = b""
) -> Iterator[tuple[float, bytes, int]]:
    endian, ts_unit = PCAP_MAGICS[magic]
    header = first + _read_exact(handle, 24 - len(first))
    linktype = struct.unpack_from(endian + "I", header, 20)[0]
    record = struct.Struct(endian + "IIII")
    while True:
        head = _read_n(handle, 16)
        if not head:
            return
        if len(head) < 16:
            warnings.warn("truncated pcap record header", CaptureWarning, stacklevel=2)
            return
        ts_sec, ts_frac, caplen, _origlen = record.unpack(head)
        if caplen > MAX_FRAME:
            raise CaptureError(f"pcap frame too large: {caplen} bytes")
        frame = _read_n(handle, caplen)
        if len(frame) < caplen:
            warnings.warn("truncated pcap frame", CaptureWarning, stacklevel=2)
            return
        yield ts_sec + ts_frac * ts_unit, frame, linktype


def _pcapng_tsresol(options: bytes, endian: str) -> float:
    """Parse the if_tsresol option (code 9) out of an IDB option list."""
    offset = 0
    while offset + 4 <= len(options):
        code, length = struct.unpack_from(endian + "HH", options, offset)
        offset += 4
        if code == 0:  # opt_endofopt
            break
        if offset + length > len(options):
            break
        value = options[offset : offset + length]
        offset += length + (-length % 4)
        if code == 9 and value:
            raw = value[0]
            exponent = raw & 0x7F
            return 10.0**-exponent if not raw & 0x80 else 2.0**-exponent
    return 1e-6


def _iter_pcapng(handle: IO[bytes], magic: bytes) -> Iterator[tuple[float, bytes, int]]:
    interfaces: list[tuple[int, float]] = []
    endian = "<"
    seen_shb = False
    skipped_packet_blocks = 0
    # The 4 magic bytes are already read, so the first block header is
    # completed here instead of re-reading them.
    head = magic + _read_n(handle, 8)
    while head:
        if len(head) < 12:
            if not seen_shb:
                raise CaptureError("truncated pcapng header")
            warnings.warn("truncated pcapng block header", CaptureWarning, stacklevel=2)
            break
        block_type = struct.unpack_from(endian + "I", head, 0)[0]
        if block_type == PCAPNG_SHB:
            bom = struct.unpack_from("<I", head, 8)[0]
            if bom == 0x1A2B3C4D:
                endian = "<"
            elif bom == 0x4D3C2B1A:
                endian = ">"
            else:
                raise CaptureError(f"invalid pcapng byte-order magic: 0x{bom:08x}")
            interfaces = []
        block_len = struct.unpack_from(endian + "I", head, 4)[0]
        if block_len < 12 or block_len % 4 != 0:
            raise CaptureError(f"invalid pcapng block length: {block_len}")
        if block_len > MAX_BLOCK:
            raise CaptureError(f"pcapng block too large: {block_len} bytes")
        rest = _read_n(handle, block_len - 12)
        if len(rest) < block_len - 12:
            if block_type == PCAPNG_SHB and not seen_shb:
                raise CaptureError("truncated pcapng header")
            warnings.warn("truncated pcapng block", CaptureWarning, stacklevel=2)
            break
        raw = head[8:] + rest
        payload = raw[:-4]
        trailing_len = struct.unpack_from(endian + "I", raw, len(raw) - 4)[0]
        if trailing_len != block_len:
            raise CaptureError(
                f"mismatched pcapng trailing block length: "
                f"{trailing_len} != {block_len}"
            )
        if block_type == PCAPNG_SHB:
            if len(payload) < 16:
                raise CaptureError(f"pcapng SHB block too short: {len(payload)} bytes")
            seen_shb = True
        elif block_type == PCAPNG_IDB:
            if len(payload) < 8:
                raise CaptureError(f"pcapng IDB block too short: {len(payload)} bytes")
            linktype = struct.unpack_from(endian + "H", payload, 0)[0]
            interfaces.append((linktype, _pcapng_tsresol(payload[8:], endian)))
        elif block_type == PCAPNG_EPB:
            if len(payload) < 20:
                raise CaptureError(f"pcapng EPB block too short: {len(payload)} bytes")
            iface_id, ts_high, ts_low, caplen = struct.unpack_from(
                endian + "IIII", payload, 0
            )
            if caplen > MAX_FRAME or 20 + caplen > len(payload):
                raise CaptureError(f"pcapng EPB caplen out of range: {caplen}")
            if iface_id >= len(interfaces):
                raise CaptureError(
                    f"pcapng EPB references unknown interface {iface_id}"
                )
            linktype, ts_unit = interfaces[iface_id]
            ts = ((ts_high << 32) | ts_low) * ts_unit
            yield ts, payload[20 : 20 + caplen], linktype
        elif block_type in (PCAPNG_PACKET_BLOCK, PCAPNG_SP_BLOCK):
            skipped_packet_blocks += 1
        head = _read_n(handle, 12)
    if skipped_packet_blocks:
        warnings.warn(
            f"{skipped_packet_blocks} unsupported pcapng packet block(s) skipped",
            CaptureWarning,
            stacklevel=2,
        )


def _iter_stream(handle: IO[bytes]) -> Iterator[tuple[float, bytes, int]]:
    first = _read_n(handle, 4)
    if len(first) < 4:
        raise CaptureError("file too short to be a capture")
    magic = struct.unpack_from("<I", first, 0)[0]
    if magic == PCAPNG_SHB:
        yield from _iter_pcapng(handle, first)
    elif magic in PCAP_MAGICS:
        yield from _iter_pcap(handle, magic, first)
    else:
        raise CaptureError(f"not a libpcap/pcapng file (magic 0x{magic:08x})")


def iter_frames(path: str | Path) -> Iterator[tuple[float, bytes, int]]:
    """Yield ``(timestamp_seconds, frame_bytes, linktype)`` for a capture file.

    Reads incrementally: only one record/block is held in memory at a time.
    """
    with open(path, "rb") as handle:
        yield from _iter_stream(handle)


def ipv4_offset(frame: bytes, linktype: int = LINKTYPE_ETHERNET) -> int | None:
    """Offset of the IPv4 header inside *frame*, or None if there is none."""
    if linktype == LINKTYPE_ETHERNET:
        if len(frame) < 14:
            return None
        ethertype = struct.unpack_from("!H", frame, 12)[0]
        offset = 14
        while ethertype in VLAN_ETHERTYPES:  # stacked tags are legal
            if len(frame) < offset + 4:
                return None
            ethertype = struct.unpack_from("!H", frame, offset + 2)[0]
            offset += 4
        return offset if ethertype == ETHERTYPE_IPV4 else None
    if linktype == LINKTYPE_LINUX_SLL:
        if len(frame) < 16 or struct.unpack_from("!H", frame, 14)[0] != ETHERTYPE_IPV4:
            return None
        return 16
    if linktype == LINKTYPE_LINUX_SLL2:
        if len(frame) < 20 or struct.unpack_from("!H", frame, 0)[0] != ETHERTYPE_IPV4:
            return None
        return 20
    if linktype in (LINKTYPE_RAW, LINKTYPE_IPV4):
        return 0
    return None


def tcp_frame(ts: float, frame: bytes, linktype: int) -> TcpFrame | None:
    """Parse one frame into a :class:`TcpFrame`, or None if it is not TCP/IPv4."""
    ip_start = ipv4_offset(frame, linktype)
    if ip_start is None or len(frame) < ip_start + 20:
        return None
    version_ihl = frame[ip_start]
    if version_ihl >> 4 != 4:
        return None
    ihl = (version_ihl & 0x0F) * 4
    if ihl < 20:
        return None
    if frame[ip_start + 9] != 6:  # protocol
        return None
    total_length = struct.unpack_from("!H", frame, ip_start + 2)[0]
    # Fragmented datagrams are not reassembled: only the first fragment carries
    # the TCP header, and its payload offset would be wrong.
    if struct.unpack_from("!H", frame, ip_start + 6)[0] & 0x1FFF:
        return None
    tcp_start = ip_start + ihl
    if len(frame) < tcp_start + 20:
        return None
    src_ip = ".".join(str(b) for b in frame[ip_start + 12 : ip_start + 16])
    dst_ip = ".".join(str(b) for b in frame[ip_start + 16 : ip_start + 20])
    src_port, dst_port, seq = struct.unpack_from("!HHI", frame, tcp_start)
    data_offset = (frame[tcp_start + 12] >> 4) * 4
    if data_offset < 20:
        return None
    # Stop at the end of the IP datagram, not at the end of the frame: Ethernet
    # pads anything shorter than 60 bytes, and that padding must never be read
    # as application data (it would look like the peer sent bytes first).
    # total_length == 0 on a large frame is a TSO super-packet; keep the frame
    # end there. On a small frame it is padding, so reject the frame.
    if total_length == 0:
        if len(frame) <= 64:
            return None
        datagram_end = len(frame)
    else:
        if total_length < ihl + data_offset:
            return None
        datagram_end = min(len(frame), ip_start + total_length)
    payload = frame[tcp_start + data_offset : datagram_end]
    return TcpFrame(
        ts=ts,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        flags=Flags(frame[tcp_start + 13]),
        payload=payload,
        seq=seq,
    )


def _seq_diff(a: int, b: int) -> int:
    d = (a - b) & 0xFFFFFFFF
    return d - 0x100000000 if d >= 0x80000000 else d


class _SeqTracker:
    """Unseen payload slices for one endpoint, in unwrapped seq space."""

    def __init__(self) -> None:
        self.base: int | None = None
        self.cursor = 0
        self.seen: list[tuple[int, int]] = []

    def unseen(self, seq: int, length: int) -> list[tuple[int, int]]:
        """Return (offset_start, offset_end) of the slices never seen before."""
        if self.base is None:
            self.base = seq
        start = self.cursor + _seq_diff(seq, (self.base + self.cursor) & 0xFFFFFFFF)
        end = start + length
        self.cursor = max(self.cursor, end)
        slices: list[tuple[int, int]] = []
        cur = start
        for s, e in self.seen:
            if e <= cur:
                continue
            if s >= end:
                break
            if s > cur:
                slices.append((cur, min(s, end)))
            cur = max(cur, e)
            if cur >= end:
                break
        if cur < end:
            slices.append((cur, end))
        self._merge(start, end)
        return [(s_val - start, e_val - start) for s_val, e_val in slices]

    def _merge(self, start: int, end: int) -> None:
        intervals = sorted([*self.seen, (start, end)])
        merged: list[tuple[int, int]] = []
        for s, e in intervals:
            if merged and s <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], e))
            else:
                merged.append((s, e))
        self.seen = merged


def collect_connections(
    path: str | Path, *, server_port: int | None = None
) -> list[Connection]:
    """Group every TCP conversation in *path* into :class:`Connection` objects.

    ``server_port`` filters to conversations involving that port, which is what
    a one-line-per-session capture needs.
    """
    # A 4-tuple can carry more than one session: a long-lived connection may
    # still be open when the same client port is reused. Session identity is
    # the initiator plus its SYN sequence number: a SYN retransmit repeats
    # both, while a fresh attempt (even a silent one reusing the tuple with a
    # new initial sequence number) repeats neither necessarily. A SYN consumes
    # one sequence number, so payload on a SYN or SYN-ACK starts at ``seq + 1``.
    groups: dict[frozenset, list[Connection]] = {}
    trackers: dict[tuple[int, Endpoint], _SeqTracker] = {}
    syn_isn: dict[int, tuple[Endpoint, int]] = {}

    def _finished(c: Connection) -> bool:
        return any(s.fin or s.rst for s in c.segments)

    def _has_traffic(c: Connection) -> bool:
        return any(s.payload for s in c.segments)

    def _reorient(c: Connection, client: Endpoint, server: Endpoint) -> None:
        """Adopt a new initiator, re-flagging the segments already recorded."""
        for seg in c.segments:
            seg.from_client = not seg.from_client
        c.client, c.server = client, server
        c.client_inferred = False

    for ts, frame, linktype in iter_frames(path):
        parsed = tcp_frame(ts, frame, linktype)
        if parsed is None:
            continue
        if server_port is not None and server_port not in (
            parsed.src_port,
            parsed.dst_port,
        ):
            continue
        a = (parsed.src_ip, parsed.src_port)
        b = (parsed.dst_ip, parsed.dst_port)
        key = frozenset((a, b))
        group = groups.setdefault(key, [])
        conn = group[-1] if group else None

        is_syn = bool(parsed.flags & Flags.SYN)
        is_ack = bool(parsed.flags & Flags.ACK)
        syn_only = is_syn and not is_ack
        synack = is_syn and is_ack

        if syn_only:
            recorded = syn_isn.get(id(conn)) if conn is not None else None
            if (
                conn is not None
                and recorded is not None
                and recorded == (a, parsed.seq)
                and not _finished(conn)
            ):
                pass  # SYN retransmit: keep the first timestamp and session
            elif (
                conn is not None
                and recorded is None
                and not _has_traffic(conn)
                and not _finished(conn)
            ):
                # Only bare ACKs precede this SYN: adopt them into this session
                # and correct their direction if the roles flip.
                if (a, b) != (conn.client, conn.server):
                    _reorient(conn, a, b)
                conn.client_inferred = False
                conn.syn_ts = ts
                syn_isn[id(conn)] = (a, parsed.seq)
            else:
                conn = Connection(client=a, server=b, syn_ts=ts)
                group.append(conn)
                syn_isn[id(conn)] = (a, parsed.seq)
        elif synack:
            # The SYN-ACK sender is the server, whatever the port numbers say.
            if conn is None:
                conn = Connection(client=b, server=a)
                group.append(conn)
            elif (
                conn.syn_ts is None
                and conn.client_inferred
                and (conn.client, conn.server) != (b, a)
            ):
                _reorient(conn, b, a)
            if a == conn.server and conn.synack_ts is None:
                conn.synack_ts = ts
        elif conn is None:
            conn = Connection(client=a, server=b, client_inferred=True)
            group.append(conn)

        if conn.client_inferred and parsed.payload and not is_syn:
            high, low = (a, b) if a[1] >= b[1] else (b, a)
            if (high, low) != (conn.client, conn.server):
                _reorient(conn, high, low)
            conn.client_inferred = False

        fin = bool(parsed.flags & Flags.FIN)
        rst = bool(parsed.flags & Flags.RST)
        from_client = a == conn.client
        data_seq = (parsed.seq + 1) & 0xFFFFFFFF if is_syn else parsed.seq
        # Retransmitted bytes are dropped, so one frame can become zero, one or
        # several segments. A payload-less frame is a single empty slice, and a
        # SYN keeps its own seq (the payload of a SYN starts at seq + 1).
        if parsed.payload:
            tracker = trackers.setdefault((id(conn), a), _SeqTracker())
            pieces = tracker.unseen(data_seq, len(parsed.payload)) or [(0, 0)]
            base_seq = data_seq
        else:
            pieces, base_seq = [(0, 0)], parsed.seq
        for i, (s_off, e_off) in enumerate(pieces):
            last = i == len(pieces) - 1
            conn.segments.append(
                Segment(
                    ts=ts,
                    from_client=from_client,
                    payload=parsed.payload[s_off:e_off],
                    fin=fin and last,
                    rst=rst and last,
                    seq=(base_seq + s_off) & 0xFFFFFFFF,
                )
            )

    def _started_at(c: Connection) -> float:
        if c.syn_ts is not None:
            return c.syn_ts
        return min((s.ts for s in c.segments), default=0.0)

    return sorted((c for group in groups.values() for c in group), key=_started_at)
