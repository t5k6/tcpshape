"""Reader tests: both file formats, the supported link layers, stream grouping."""

from __future__ import annotations

import struct

import pytest
from helpers import (
    ACK,
    CLIENT_IP,
    CLIENT_PORT,
    FIN,
    SERVER_IP,
    SERVER_PORT,
    SYN,
    client_frame,
    server_frame,
    write_pcap,
    write_pcapng,
)
from helpers import (
    tcp_frame as build_tcp_frame,
)

from tcpshape.profile import profile_connection
from tcpshape.reader import (
    CaptureError,
    CaptureWarning,
    _iter_stream,
    collect_connections,
    iter_frames,
    tcp_frame,
)


def test_pcap_and_pcapng_agree(tmp_path, handshake):
    packets = handshake()
    pcap = write_pcap(tmp_path / "a.pcap", packets)
    pcapng = write_pcapng(tmp_path / "a.pcapng", packets)
    a = collect_connections(pcap)
    b = collect_connections(pcapng)

    assert len(a) == len(b) == 1
    assert a[0].client == b[0].client
    assert a[0].server == b[0].server
    assert [s.payload for s in a[0].segments] == [s.payload for s in b[0].segments]
    assert a[0].syn_ts == pytest.approx(b[0].syn_ts, abs=1e-6)


def test_big_endian_pcapng_is_read(tmp_path, handshake):
    """A big-endian section used to yield nothing, without raising.

    Only the SHB type is endian-proof; IDB and EPB types read as little-endian
    gave 0x01000000 and 0x06000000, so every block after the header was skipped.
    """
    packets = handshake()

    little = collect_connections(write_pcapng(tmp_path / "le.pcapng", packets))
    big = collect_connections(write_pcapng(tmp_path / "be.pcapng", packets, endian=">"))

    assert len(big) == 1
    assert big[0].server == little[0].server
    assert [s.payload for s in big[0].segments] == [
        s.payload for s in little[0].segments
    ]


def test_big_endian_ns_pcapng_timestamps(tmp_path, handshake):
    packets = [(ts + 100.0, f) for ts, f in handshake()]
    path = write_pcapng(tmp_path / "be9.pcapng", packets, endian=">", tsresol=9)
    (conn,) = collect_connections(path)

    assert conn.syn_ts == pytest.approx(100.0)
    assert conn.synack_ts == pytest.approx(100.02)
    p = profile_connection(conn, greeting_size=16)

    assert p.connect_ms == 20.0
    assert p.hello_ms == 30.0


class _ShortReader:
    def __init__(self, data: bytes, chunk: int = 3):
        self._data = data
        self._pos = 0
        self._chunk = chunk

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = len(self._data) - self._pos
        n = min(size, self._chunk, len(self._data) - self._pos)
        out = self._data[self._pos : self._pos + n]
        self._pos += n
        return out

    def seek(self, *a, **k):
        raise OSError("no seek")


def test_non_seekable_stream(tmp_path, handshake):
    for writer, name in ((write_pcap, "s.pcap"), (write_pcapng, "s.pcapng")):
        path = writer(tmp_path / name, handshake())
        expected = list(iter_frames(path))
        got = list(_iter_stream(_ShortReader(path.read_bytes())))

        assert got == expected


def test_clean_eof_no_warning(tmp_path, handshake):
    import warnings as _w

    with _w.catch_warnings():
        _w.simplefilter("error")
        collect_connections(write_pcap(tmp_path / "a.pcap", handshake()))
        collect_connections(write_pcapng(tmp_path / "a.pcapng", handshake()))


def test_truncated_pcap_keeps_partials(tmp_path, handshake):
    path = write_pcap(tmp_path / "t.pcap", handshake())
    data = path.read_bytes()
    path.write_bytes(data[:-5])

    with pytest.warns(CaptureWarning):
        conns = collect_connections(path)

    assert len(conns) == 1


def test_truncated_pcapng_keeps_partials(tmp_path, handshake):
    path = write_pcapng(tmp_path / "t.pcapng", handshake())
    data = path.read_bytes()
    path.write_bytes(data[:-5])

    with pytest.warns(CaptureWarning):
        conns = collect_connections(path)

    assert len(conns) == 1


def test_oversized_caplen_rejected(tmp_path, handshake):
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    body = struct.pack("<IIII", 1, 0, 0xFFFFFFFF, 0xFFFFFFFF)
    path = tmp_path / "big.pcap"
    path.write_bytes(header + body)

    with pytest.raises(CaptureError):
        list(iter_frames(path))


def _mutate_frame(**kw):
    base = bytearray(client_frame(ACK, b"abcd"))
    # eth 14, ip at 14: ihl byte at 14, total len at 16:18, tcp at 34, dataoff at 34+12

    if "ihl" in kw:
        base[14] = 0x40 | (kw["ihl"] // 4)

    if "total" in kw:
        base[16:18] = struct.pack("!H", kw["total"])

    if "dataoff" in kw:
        base[46] = (kw["dataoff"] // 4) << 4
    return bytes(base)


def test_packet_validation():
    assert tcp_frame(1.0, _mutate_frame(ihl=16), 1) is None
    assert tcp_frame(1.0, _mutate_frame(dataoff=16), 1) is None
    assert tcp_frame(1.0, _mutate_frame(total=30), 1) is None
    small = _mutate_frame(total=0)

    assert len(small) <= 64
    assert tcp_frame(1.0, small, 1) is None
    large = bytearray(_mutate_frame(total=0))
    large += b"x" * 80
    parsed = tcp_frame(1.0, bytes(large), 1)

    assert parsed is not None and parsed.payload.startswith(b"abcd")


def test_snaplen_truncated_syn_parses():
    frame = bytearray(client_frame(SYN))
    frame[46] = 10 << 4
    frame[16:18] = struct.pack("!H", 60)
    parsed = tcp_frame(1.0, bytes(frame[:54]), 1)

    assert parsed is not None
    assert parsed.payload == b""
    assert parsed.flags & 0x02


def _server_seq_packets(seqs):
    packets = [
        (0.0, client_frame(SYN, ident=1, seq=1000)),
        (0.02, server_frame(SYN | ACK, ident=2, seq=5000)),
    ]
    t = 0.05

    for i, (seq, payload) in enumerate(seqs):
        packets.append((t, server_frame(ACK, payload, ident=10 + i, seq=seq)))
        t += 0.01
    packets.append((t + 0.01, server_frame(FIN | ACK, ident=99, seq=9999)))
    return packets


def test_seq_dedup_exact_and_overlap(tmp_path):
    greet = bytes(range(16))
    cases = [
        ([(5001, greet), (5001, greet)], 16, "greeted_then_fin"),
        ([(100, b"a" * 16), (108, b"b" * 16)], 24, None),
        ([(116, b"a" * 16), (100, b"b" * 32)], 32, None),
        ([(110, b"a" * 10), (100, b"b" * 30)], 30, None),
        ([(0xFFFFFFF8, b"a" * 16), (0, b"b" * 16)], 24, None),
        ([(116, b"a" * 16), (100, b"b" * 16)], 32, None),
    ]

    for idx, (seqs, expect, verdict) in enumerate(cases):
        packets = _server_seq_packets(seqs)
        path = write_pcap(tmp_path / f"case{idx}.pcap", packets)
        (conn,) = collect_connections(path)
        p = profile_connection(conn, greeting_size=16)

        assert p.bytes_server == expect, (idx, p)
        if verdict:
            assert p.verdict == verdict


def test_client_dedup(tmp_path):
    packets = [
        (0.0, client_frame(SYN, ident=1, seq=1000)),
        (0.02, server_frame(SYN | ACK, ident=2, seq=5000)),
        (0.05, client_frame(ACK, b"a" * 10, ident=3, seq=1001)),
        (0.06, client_frame(ACK, b"a" * 10, ident=4, seq=1001)),
    ]
    (conn,) = collect_connections(write_pcap(tmp_path / "c.pcap", packets))

    assert profile_connection(conn).bytes_client == 10


def test_port_filter_keeps_only_the_requested_conversation(tmp_path, handshake):
    other_port = SERVER_PORT + 1
    packets = [
        *handshake(),
        (
            0.3,
            build_tcp_frame(
                CLIENT_IP, SERVER_IP, CLIENT_PORT + 1, other_port, SYN, ident=8
            ),
        ),
        (
            0.31,
            build_tcp_frame(
                SERVER_IP, CLIENT_IP, other_port, CLIENT_PORT + 1, SYN | ACK, ident=9
            ),
        ),
    ]
    pcap = write_pcap(tmp_path / "p.pcap", packets)

    assert len(collect_connections(pcap)) == 2
    assert len(collect_connections(pcap, server_port=SERVER_PORT)) == 1
    assert collect_connections(pcap, server_port=1) == []


def test_nanosecond_pcap_magic_is_accepted(tmp_path):
    frame = client_frame(SYN)
    header = struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)
    body = struct.pack("<IIII", 5, 250_000, len(frame), len(frame)) + frame
    path = tmp_path / "ns.pcap"
    path.write_bytes(header + body)
    (ts, data, linktype) = next(iter_frames(path))

    assert ts == pytest.approx(5.00025, abs=1e-9)
    assert data == frame
    assert linktype == 1


def test_linux_cooked_headers_are_parsed(tmp_path):
    tcp = struct.pack(
        "!HHIIBBHHH", 40000, SERVER_PORT, 1, 0, (5 << 4), SYN, 65535, 0, 0
    )
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(tcp),
        1,
        0x4000,
        64,
        6,
        0,
        bytes([10, 0, 0, 5]),
        bytes(int(o) for o in SERVER_IP.split(".")),
    )
    sll = struct.pack("!HHH8sH", 0, 1, 6, b"\x00" * 8, 0x0800)
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 113)
    frame = sll + ip + tcp
    body = struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame
    path = tmp_path / "sll.pcap"
    path.write_bytes(header + body)
    parsed = tcp_frame(1.0, frame, 113)

    assert parsed is not None
    assert parsed.src_port == 40000
    assert parsed.dst_port == SERVER_PORT


def test_ipv6_and_non_tcp_frames_are_skipped(tmp_path):
    udp = struct.pack("!HHIIBBHHH", 40000, SERVER_PORT, 0, 0, (5 << 4), 0, 65535, 0, 0)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(udp),
        1,
        0x4000,
        64,
        17,
        0,
        bytes([10, 0, 0, 5]),
        bytes(int(o) for o in SERVER_IP.split(".")),
    )
    eth = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", 0x0800)
    path = tmp_path / "udp.pcap"
    frame = eth + ip + udp
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    path.write_bytes(
        header + struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame
    )

    assert collect_connections(path) == []


def test_ethernet_padding_is_not_payload(tmp_path):
    """A 40-byte datagram in a padded 60-byte frame has no payload.

    Real NICs pad short frames to 60 bytes. Reading to the end of the frame
    counted that padding as application data, which made a padding-only ACK look
    like the peer had spoken first.
    """
    padded = client_frame(SYN, pad=True)

    assert len(padded) == 60
    parsed = tcp_frame(1.0, padded, 1)

    assert parsed is not None
    assert parsed.payload == b""


def test_padding_does_not_swallow_real_payload(tmp_path, handshake):
    """The truncation must cut padding, not the payload that follows it."""
    packets = handshake(greeting=bytes(range(16)))
    frame = next(f for ts, f in packets if len(f) > 60)
    parsed = tcp_frame(1.0, frame + b"\x00" * 40, 1)

    assert parsed is not None
    assert len(parsed.payload) == 16


def test_not_a_capture_raises(tmp_path):
    path = tmp_path / "junk.bin"
    path.write_bytes(b"not a capture at all, really not" * 4)

    with pytest.raises(CaptureError):
        list(iter_frames(path))


def test_reused_four_tuple_splits_into_two_connections(tmp_path, handshake):
    """A new SYN after the previous session talked is a new session."""
    old = [
        (1.00, server_frame(ACK, b"\x07" * 24, ident=1)),
        (1.10, client_frame(ACK, b"\x08" * 24, ident=2)),
    ]
    fresh = [(ts + 5.0, frame) for ts, frame in handshake()]
    pcap = write_pcap(tmp_path / "reuse.pcap", old + fresh)
    conns = collect_connections(pcap)

    assert len(conns) == 2
    assert conns[0].syn_ts is None  # mid-stream, started before the capture
    assert conns[1].syn_ts is not None


def test_syn_retransmit_does_not_split_the_session(tmp_path, handshake):
    retransmit = [
        (0.00, client_frame(SYN, ident=1, seq=1000)),
        (1.00, client_frame(SYN, ident=1, seq=1000)),
    ] + [(ts + 2.0, frame) for ts, frame in handshake()[1:]]
    pcap = write_pcap(tmp_path / "retx.pcap", retransmit)
    (conn,) = collect_connections(pcap)

    assert conn.syn_ts == pytest.approx(0.0)
    assert profile_connection(conn, greeting_size=16).connect_ms == 2020.0


def test_syn_payload_retransmit_stays_one_session(tmp_path):
    data = b"hello-s"
    packets = [
        (0.0, client_frame(SYN, data, ident=1, seq=1000)),
        (1.0, client_frame(SYN, data, ident=1, seq=1000)),
        (1.02, server_frame(SYN | ACK, ident=2, seq=5000)),
        (1.03, client_frame(ACK, b"", ident=3, seq=1001 + len(data))),
    ]
    (conn,) = collect_connections(write_pcap(tmp_path / "r.pcap", packets))

    assert conn.syn_ts == pytest.approx(0.0)
    assert profile_connection(conn).bytes_client == len(data)


def test_new_attempt_same_tuple_new_isn_starts_new_session(tmp_path):
    packets = [
        (0.0, client_frame(SYN, ident=1, seq=1000)),
        (2.0, client_frame(SYN, ident=1, seq=9000)),
        (2.02, server_frame(SYN | ACK, ident=2, seq=5000)),
    ]
    conns = collect_connections(write_pcap(tmp_path / "n.pcap", packets))

    assert len(conns) == 2
    assert conns[0].syn_ts == pytest.approx(0.0)
    assert conns[1].syn_ts == pytest.approx(2.0)
    assert conns[1].synack_ts == pytest.approx(2.02)
    assert profile_connection(conns[1]).connect_ms == 20.0


def test_syn_payload_counts_from_seq_plus_one(tmp_path):
    data = b"DATA"
    packets = [
        (0.0, client_frame(SYN, data, ident=1, seq=1000)),
        (0.01, client_frame(ACK, data, ident=9, seq=1001)),
    ]
    (conn,) = collect_connections(write_pcap(tmp_path / "p.pcap", packets))

    assert profile_connection(conn).bytes_client == len(data)
    payloads = conn.payloads(True)

    assert len(payloads) == 1 and payloads[0].payload == data


def test_synack_payload_counts_from_seq_plus_one(tmp_path):
    data = b"GREET!"
    packets = [
        (0.0, client_frame(SYN, ident=1, seq=1000)),
        (0.02, server_frame(SYN | ACK, data, ident=2, seq=5000)),
        (0.03, server_frame(ACK, data, ident=3, seq=5001)),
    ]
    (conn,) = collect_connections(write_pcap(tmp_path / "sa.pcap", packets))

    assert profile_connection(conn).bytes_server == len(data)


def test_synack_sender_is_server_even_with_high_port(tmp_path):
    packets = [
        (
            0.0,
            build_tcp_frame(
                "10.0.0.1", "10.0.0.2", 40000, 9000, SYN | ACK, b"", 1, False, 7000
            ),
        ),
        (
            0.01,
            build_tcp_frame(
                "10.0.0.2", "10.0.0.1", 9000, 40000, ACK, b"hi", 2, False, 123
            ),
        ),
    ]
    (conn,) = collect_connections(write_pcap(tmp_path / "hp.pcap", packets))

    assert conn.server == ("10.0.0.1", 40000)
    assert conn.client == ("10.0.0.2", 9000)


def test_late_syn_after_synack_keeps_connect_positive(tmp_path):
    packets = [
        (0.0, server_frame(SYN | ACK, ident=2, seq=5000)),
        (0.02, client_frame(SYN, ident=1, seq=1000)),
    ]
    (conn,) = collect_connections(write_pcap(tmp_path / "late.pcap", packets))

    assert profile_connection(conn).connect_ms is None


def test_duplicate_payload_with_fin_keeps_close(tmp_path):
    packets = [
        (0.0, client_frame(SYN, ident=1, seq=1000)),
        (0.02, server_frame(SYN | ACK, ident=2, seq=5000)),
        (0.05, server_frame(ACK, b"a" * 10, ident=3, seq=5001)),
        (0.06, server_frame(FIN | ACK, b"a" * 10, ident=4, seq=5001)),
    ]
    (conn,) = collect_connections(write_pcap(tmp_path / "d.pcap", packets))
    p = profile_connection(conn)

    assert p.bytes_server == 10
    assert p.close == "fin"


# The client deliberately owns the lower port here: the port-based guess would
# point the wrong way, so it must not run once a SYN has fixed the roles.
LOW_PORT, HIGH_PORT = 12000, 40000


def test_syn_after_bare_ack_keeps_orientation(tmp_path):
    """A SYN confirms the roles, so later payload must not re-guess them.

    A bare ACK, then a SYN from the same side, then payload used to leave the
    connection flagged as inferred through the SYN, so the next payload segment
    re-guessed client/server from the port numbers and flipped both.
    """
    packets = [
        (0.00, build_tcp_frame(CLIENT_IP, SERVER_IP, LOW_PORT, HIGH_PORT, ACK)),
        (
            0.50,
            build_tcp_frame(
                CLIENT_IP, SERVER_IP, LOW_PORT, HIGH_PORT, SYN, b"abc", 2, False, 1000
            ),
        ),
        (
            0.51,
            build_tcp_frame(
                CLIENT_IP,
                SERVER_IP,
                LOW_PORT,
                HIGH_PORT,
                ACK,
                b"d" * 40,
                3,
                False,
                1004,
            ),
        ),
    ]
    (conn,) = collect_connections(write_pcap(tmp_path / "o.pcap", packets))

    assert conn.client == (CLIENT_IP, LOW_PORT)
    assert conn.server == (SERVER_IP, HIGH_PORT)
    assert conn.client_inferred is False
    assert profile_connection(conn).bytes_client == 43


def test_bare_ack_before_syn_flips_from_client(tmp_path):
    packets = [
        (0.0, server_frame(ACK, ident=1, seq=5001)),
        (0.05, client_frame(SYN, ident=2, seq=1000)),
        (0.07, server_frame(SYN | ACK, ident=3, seq=5000)),
    ]
    (conn,) = collect_connections(write_pcap(tmp_path / "b.pcap", packets))

    assert conn.client == (CLIENT_IP, CLIENT_PORT)
    assert conn.segments[0].from_client is False
    assert conn.syn_ts == pytest.approx(0.05)


def test_tcp_fragment_flags_and_zero_total_length():
    first = bytearray(client_frame(ACK, b"abcd"))
    struct.pack_into("!H", first, 20, 0x2000)

    assert tcp_frame(1.0, bytes(first), 1) is not None
    offset_frame = bytearray(client_frame(ACK, b"abcd"))
    struct.pack_into("!H", offset_frame, 20, 0x0001)

    assert tcp_frame(1.0, bytes(offset_frame), 1) is None


def _pcapng_block(kind, body, endian="<"):
    total = 12 + len(body)
    return (
        struct.pack(endian + "II", kind, total)
        + body
        + struct.pack(endian + "I", total)
    )


def _shb(endian="<"):
    return _pcapng_block(
        0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1), endian
    )


def _idb(endian="<"):
    return _pcapng_block(1, struct.pack(endian + "HHI", 1, 0, 65535), endian)


def test_pcapng_invalid_bom(tmp_path):
    bad = _pcapng_block(0x0A0D0D0A, struct.pack("<IHHq", 0xDEADBEEF, 1, 0, -1))
    path = tmp_path / "bad.pcapng"
    path.write_bytes(bad)

    with pytest.raises(CaptureError):
        list(iter_frames(path))


def test_pcapng_block_len_not_multiple_of_4(tmp_path):
    path = tmp_path / "l.pcapng"
    path.write_bytes(_shb()[:8] + struct.pack("<I", 13) + b"12345")

    with pytest.raises(CaptureError):
        list(iter_frames(path))


def test_pcapng_oversized_block(tmp_path):
    path = tmp_path / "o.pcapng"
    path.write_bytes(_shb()[:8] + struct.pack("<I", 0xFFFFFFFC) + b"x" * 16)

    with pytest.raises(CaptureError):
        list(iter_frames(path))


def test_pcapng_mismatched_trailing_length(tmp_path):
    body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    total = 12 + len(body)
    bad = struct.pack("<II", 0x0A0D0D0A, total) + body + struct.pack("<I", total + 4)
    path = tmp_path / "m.pcapng"
    path.write_bytes(bad)

    with pytest.raises(CaptureError):
        list(iter_frames(path))


def test_pcapng_short_blocks(tmp_path):
    cases = {
        "shb": _pcapng_block(0x0A0D0D0A, b"1234"),
        "idb": _shb() + _pcapng_block(1, b"1234"),
        "epb": _shb() + _idb() + _pcapng_block(6, b"1234567890123456"),
    }

    for name, data in cases.items():
        path = tmp_path / f"{name}.pcapng"
        path.write_bytes(data)

        with pytest.raises(CaptureError):
            list(iter_frames(path))


def test_pcapng_epb_caplen_beyond_payload(tmp_path):
    body = struct.pack("<IIIII", 0, 0, 0, 100, 100) + b"1234"
    path = tmp_path / "c.pcapng"
    path.write_bytes(_shb() + _idb() + _pcapng_block(6, body))

    with pytest.raises(CaptureError):
        list(iter_frames(path))


def test_pcapng_epb_unknown_interface(tmp_path):
    body = struct.pack("<IIIII", 7, 0, 0, 4, 4) + b"1234"
    path = tmp_path / "u.pcapng"
    path.write_bytes(_shb() + _idb() + _pcapng_block(6, body))

    with pytest.raises(CaptureError, match="unknown interface 7"):
        list(iter_frames(path))


def test_pcapng_spb_warns_once_isb_silent(tmp_path):
    import warnings as _w

    spb = _pcapng_block(3, struct.pack("<I", 4) + b"1234")
    isb = _pcapng_block(5, struct.pack("<II", 0, 0))
    path = tmp_path / "s.pcapng"
    path.write_bytes(_shb() + _idb() + spb + isb)

    with _w.catch_warnings(record=True) as caught:
        _w.simplefilter("always")
        list(iter_frames(path))
    msgs = [str(w.message) for w in caught if issubclass(w.category, CaptureWarning)]

    assert len(msgs) == 1 and "unsupported pcapng packet block" in msgs[0]


def test_truncated_initial_headers_raise(tmp_path):
    pcap_header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    path = tmp_path / "h.pcap"
    path.write_bytes(pcap_header[:10])

    with pytest.raises(CaptureError):
        list(iter_frames(path))
    ng = tmp_path / "h.pcapng"
    ng.write_bytes(_shb()[:10])

    with pytest.raises(CaptureError):
        list(iter_frames(ng))


def test_truncated_after_connection_keeps_payload_and_close(tmp_path, handshake):
    path = write_pcap(tmp_path / "t.pcap", handshake())
    path.write_bytes(path.read_bytes()[:-5])

    with pytest.warns(CaptureWarning):
        (conn,) = collect_connections(path)
    p = profile_connection(conn, greeting_size=16)

    assert p.bytes_server >= 16 and p.bytes_client == 46
    assert p.close is None
