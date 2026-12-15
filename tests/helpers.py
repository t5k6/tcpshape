"""Frame builders and capture writers shared by the tests.

A plain module rather than conftest imports: `from conftest import ...` only
works because of pytest's import behaviour, which is easy to break.
"""

from __future__ import annotations

import struct
from pathlib import Path

CLIENT_IP = "10.0.0.5"
SERVER_IP = "203.0.113.9"
SERVER_PORT = 12000
CLIENT_PORT = 40000

SYN = 0x02
ACK = 0x10
FIN = 0x01
RST = 0x04

# Ethernet pads every frame to 60 bytes; a bare SYN-ACK is 54 bytes on the wire.
MIN_ETHERNET_FRAME = 60


def tcp_frame(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    flags: int,
    payload: bytes = b"",
    ident: int = 1,
    pad: bool = False,
    seq: int = 0,
) -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, (5 << 4), flags, 65535, 0, 0)
    total_len = 20 + len(tcp) + len(payload)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ident,
        0x4000,
        64,
        6,
        0,
        bytes(int(o) for o in src.split(".")),
        bytes(int(o) for o in dst.split(".")),
    )
    eth = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", 0x0800)
    frame = eth + ip + tcp + payload
    if pad and len(frame) < MIN_ETHERNET_FRAME:
        frame += b"\x00" * (MIN_ETHERNET_FRAME - len(frame))
    return frame


def client_frame(
    flags: int, payload: bytes = b"", ident: int = 1, pad: bool = False, seq: int = 0
) -> bytes:
    return tcp_frame(
        CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, flags, payload, ident, pad, seq
    )


def server_frame(
    flags: int, payload: bytes = b"", ident: int = 1, pad: bool = False, seq: int = 0
) -> bytes:
    return tcp_frame(
        SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, flags, payload, ident, pad, seq
    )


def write_pcap(path: Path, packets: list[tuple[float, bytes]]) -> Path:
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    body = b""
    for ts, frame in packets:
        total = round(ts * 1_000_000)
        sec, usec = divmod(total, 1_000_000)
        body += struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame
    path.write_bytes(header + body)
    return path


def _block(kind: int, body: bytes, endian: str = "<") -> bytes:
    total = 12 + len(body)
    return (
        struct.pack(endian + "II", kind, total)
        + body
        + struct.pack(endian + "I", total)
    )


def write_pcapng(
    path: Path, packets: list[tuple[float, bytes]], endian: str = "<", tsresol: int = 6
) -> Path:
    """Write a one-section pcapng file, little- or big-endian."""
    shb = _block(0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1), endian)
    idb_options = struct.pack(endian + "HHB3x", 9, 1, tsresol) + struct.pack(
        endian + "HH", 0, 0
    )
    idb = _block(1, struct.pack(endian + "HHI", 1, 0, 65535) + idb_options, endian)
    body = b""
    for ts, frame in packets:
        usec = round(ts * (10**tsresol))
        padded = frame + b"\x00" * (-len(frame) % 4)
        body += _block(
            6,
            struct.pack(
                endian + "IIIII",
                0,
                (usec >> 32) & 0xFFFFFFFF,
                usec & 0xFFFFFFFF,
                len(frame),
                len(frame),
            )
            + padded,
            endian,
        )
    path.write_bytes(shb + idb + body)
    return path
