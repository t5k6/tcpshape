# tcpshape

[![ci](https://github.com/t5k6/tcpshape/actions/workflows/ci.yml/badge.svg)](https://github.com/t5k6/tcpshape/actions/workflows/ci.yml)
[![pypi](https://img.shields.io/pypi/v/tcpshape)](https://pypi.org/project/tcpshape/)
[![python](https://img.shields.io/pypi/pyversions/tcpshape)](https://pypi.org/project/tcpshape/)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

Describe the **shape of a TCP handshake** from a packet capture, in one line per
session — dependency-free, and runnable where Wireshark is not an option.

* [Why this exists](#why-this-exists)
* [Scope and limits](#scope-and-limits)
* [Install](#install)
* [Command line](#command-line)
* [Library](#library)
* [Notes](#notes)
* [Development](#development)

```
pip install tcpshape        # or: uv add tcpshape
tcpshape profile capture.pcap --greeting-size 16
```

```
server                      cport   syn   connect_ms  first     hello_ms   probe_ms   close  verdict                 finding
---------------------------------------------------------------------------------------------------------------------------------------------
203.0.113.9:12000           46196   yes   63.0        server    54.8       128.7      fin    greeted_and_replied     -
198.51.100.7:4002           37138   yes   52.8        server    57.0       746.1      fin    greeted_then_fin        -
```

The first session replied beyond the greeting and then closed: healthy. The second
greeted and closed without replying: a rejection or a stalled peer. Both numbers
and timings are from a real capture, with the addresses replaced. Add `--greeting-size`
for your own protocol, or the default of 0 treats any server byte as a reply.

One row per TCP conversation: who spoke first, how long the connect took, when
the first server bytes arrived, whether a probe was sent before the greeting,
and how the session ended. It tells you *why* a handshake is slow or dead, which
a packet dump makes you read by hand.

## Why this exists

Two things are awkward when a handshake misbehaves on a box that is not your
laptop:

1. **Reading captures** usually means scapy (heavy, C extensions) or shelling out
   to tshark. This parses libpcap and pcapng with the standard library only and
   groups frames into per-connection streams as it goes.
2. **Taking a capture** on an embedded or router image is often impossible: the
   package feed wants `dumpcap` for wireshark, and prebuilt tshark binaries are
   architecture-specific (an aarch64 build cannot run on an armv7 box). A raw
   `AF_PACKET` socket needs nothing but root — so the same tool can capture on
   the device and profile on your machine.

## Scope and limits

Read this before reaching for it:

* **IPv4 + TCP only.** IPv6 and UDP are skipped, never guessed at. Only the
  first fragment of a fragmented datagram is parsed (its payload is cut at the
  fragment end); the rest is not reassembled.
* **No reassembly.** Payload is attributed to the segment it arrived in; this is
  enough for handshake timing, not for building application messages.
  Retransmitted payload bytes are counted once (sequence-number deduplication
  in `collect_connections`).
* `iter_frames` is bounded-memory (one record/block at a time), while
  `collect_connections` retains every matched connection and its payload bytes.
* Capture timestamps are taken in userspace after receive; expect jitter on
  loaded or slow hosts. Capture is Ethernet-only (no `ppp`/`tun`/WireGuard/
  PPPoE yet).
* A frame with IP total length 0 is accepted only above 64 bytes as a
  compatibility heuristic for TSO super-packets (it can count trailing bytes
  as data); smaller frames are rejected as padding.
* Unsupported pcapng packet blocks (Simple Packet Block, obsolete Packet Block)
  warn once (`CaptureWarning`) and are skipped.
* A truncated capture warns once (`CaptureWarning`) and keeps the
  connections from complete records read so far; a truncated initial header
  raises `CaptureError`.
* Timestamps come from the capture clock; only relative timings are meaningful.
* The verdict vocabulary describes **shape**, not protocol. Application meaning
  is supplied by you (see `classify=`).

## Install

Python 3.10+. No runtime dependencies.

```
pip install tcpshape
```

## Command line

```
tcpshape profile capture.pcap [more.pcapng ...] [--port 12000] [--greeting-size 16] [--json out.json]
tcpshape capture --host 203.0.113.9 --port 12000 --seconds 15 [--interface eth0] -o cap.pcap
tcpshape --version
python -m tcpshape --help
```

`tcpshape capture` needs root (or `CAP_NET_RAW`) and is Linux-only; it writes a
classic libpcap file that anything can read. `tcpshape profile` runs anywhere,
including Windows.

## Library

### Reading a capture

```python
from tcpshape import collect_connections

for conn in collect_connections("capture.pcapng", server_port=12000):
    print(conn.client, "->", conn.server, "syn at", conn.syn_ts)
    first = conn.first_client_payload
    print("  first client bytes:", len(first.payload) if first else 0)
    print("  closed by:", conn.close_ts)
    for seg in conn.segments:
        print(
            "   ",
            round(seg.ts, 3),
            "client" if seg.from_client else "server",
            len(seg.payload),
            "bytes",
        )
```

Supported input:

* classic libpcap, microsecond and nanosecond variants, both byte orders
* pcapng (SHB / IDB / EPB) as written by tshark, tcpdump and dumpcap, including
  the `if_tsresol` option that sets nanosecond resolution
* link layers: Ethernet (any number of stacked VLAN tags: 0x8100/0x88A8/0x9100),
  Linux cooked v1/v2, raw IP

Lower level: `iter_frames(path)` yields `(timestamp, frame_bytes, linktype)`, and
`tcp_frame(ts, frame, linktype)` parses a single frame into a `TcpFrame`
(`.payload` is cut at the IP datagram length, so Ethernet padding is not mistaken
for data).

### Describing a handshake

```python
from tcpshape import collect_connections, profile_connection

(conn,) = collect_connections("capture.pcap", server_port=12000)
exchange = profile_connection(conn, greeting_size=16)
print(exchange)
```

```
Exchange(server='203.0.113.9:12000', client_port=46196, syn_seen=True, connect_ms=63.0, first_speaker='server', hello_ms=54.8, probe_ms=128.7, probe_before_hello=False, close='fin', verdict='greeted_and_replied', bytes_client=46, bytes_server=36, finding=None)
```

Fields: `connect_ms` is first observed SYN → first observed SYN-ACK
(including any retransmission wait), `hello_ms` is **SYN-ACK → first server
bytes** (not SYN, so `connect_ms + hello_ms` is the full wait), `probe_ms` is SYN →
first client bytes, `first_speaker` is `client`, `server` or `silent`, and
`close` is `fin`, `rst` or `None` — the first teardown from either side.

| verdict | meaning |
|---|---|
| `mid_stream` | no SYN captured: timings describe the middle of a session |
| `silent` / `silent_rst` / `silent_fin` | neither side sent any payload |
| `client_first` / `client_first_closed` | the client spoke, the server never did |
| `greeted_after_client` | the server answered only after the client sent first |
| `greeted_and_replied` | more than `greeting_size` server bytes, closing or not |
| `greeted_then_fin` / `greeted_then_rst` | greeted, replied no further, then hung up |
| `greeted_then_silent` | greeted, then nothing |

`greeting_size` is how many leading server bytes count as a greeting. It is a
parameter because only you know your protocol's framing.

Application meaning is yours: pass `classify=` and its label is stored in
`finding`. Exceptions from the classifier are swallowed, so a bug in your
protocol code cannot break a report.

```python
def classify(conn):
    server_bytes = b"".join(s.payload for s in conn.payloads(False))
    return "handshake_accepted" if b"WELCOME" in server_bytes else "rejected"


profile_connection(conn, classify=classify, greeting_size=9)
```

## Notes

* A 4-tuple reused by a later session becomes two `Connection`s: a fresh SYN
  with a different initial sequence number starts a new session (even after a
  silent attempt), while a SYN retransmit (same initial sequence number)
  stays in its own session; payload on a SYN/SYN-ACK counts from `seq + 1`.
* A capture taken on the receiving side has Ethernet padding on short frames;
  payload is cut at the IP total length so that padding never reads as data.
* Use `--interface eth0` on bridged hosts so a frame is not recorded twice;
  without it, capture warns on stderr. A zero-frame capture exits 1 with a
  diagnostic on stderr.
* `TCP` sequence numbers: `TcpFrame.seq` and `Segment.seq` are set by the
  parser; duplicate segments keep FIN/RST flags with an empty payload.
* `capture` writes microsecond-resolution libpcap; `profile` reads both pcap and
  pcapng and both timestamp resolutions.

## Development

Python 3.10+ and [uv](https://docs.astral.sh/uv/). No runtime dependencies, so
there is nothing to install beyond the dev extra.

```
uv sync --extra dev
uv run pytest -q
uv run ruff check .
uv run ruff format --check .
uv run python -m build      # wheel + sdist into dist/
```

`pyproject.toml` holds the Python floor, the Ruff rule set and the pytest
configuration; CI runs the same three commands on 3.10–3.14 for Linux and
Windows. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the module layout and the
rules a change has to keep (no dependencies, shape not protocol, bounded memory).

## License

MIT — see [`LICENSE`](LICENSE) and [`CHANGELOG.md`](CHANGELOG.md).
