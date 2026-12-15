# Changelog

All notable changes to this project are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.1.0 — 2026-12-15

First release.

### Added

- `tcpshape profile` prints one row per TCP conversation: first speaker, connect
  time, time to the first server byte, first client byte, teardown and a shape
  verdict.
- `tcpshape capture` takes a libpcap capture on a Linux host with nothing but
  root, for images where wireshark cannot be installed.
- Library: `collect_connections()`, `profile_connection()`, `render()`,
  `iter_frames()`, `tcp_frame()`.
- Reads classic libpcap (µs and ns, both byte orders) and pcapng (SHB/IDB/EPB,
  `if_tsresol`, both byte orders). Link layers: Ethernet with stacked VLAN tags,
  Linux cooked v1/v2 and raw IP.
- No dependencies, standard library only, Python 3.10+.
- Payload ends at the IP total length, so Ethernet padding on short frames is
  never read as data.
- A SYN retransmit does not overwrite the first SYN, so `connect_ms` is the
  elapsed time from the first observed SYN to the first observed SYN-ACK,
  including any retransmission wait.
- New API/flags: `TcpFrame.seq` / `Segment.seq`, `CaptureWarning`, big-endian
  `if_tsresol` support, non-seekable stream reading, the capture
  `--interface` flag, and a SYN-ACK determines the server endpoint.
- Verdicts describe shape only; protocol meaning comes from your `classify=`
  callback or the `--greeting-size` option.
- A file that ends mid-record is truncated-with-warning: complete records
  read so far are kept (a partly seen connection can appear), and a
  `CaptureWarning` is issued once.
- Packet sizes are capped at 256 KiB and pcapng blocks at 1 MiB, independent
  of the file's own snaplen.
- Retransmitted bytes are removed from the per-connection streams.
  `collect_connections()` retains every matched connection and its payload
  bytes (open or closed) for the lifetime of the returned list; `iter_frames()`
  alone is bounded-memory.
- `tcpshape capture` warns on stderr when the interface is not given, and
  exits non-zero if no frame is written.
- `-V` / `--version` prints the version; `python -m tcpshape` works too.
