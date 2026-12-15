"""Capture TCP traffic on a host that has no tshark (root / CAP_NET_RAW).

Wireshark is not installable everywhere: on OpenWrt/Buildroot-style images the
package feed wants ``dumpcap`` for wireshark, and prebuilt tshark binaries are
architecture specific (an aarch64 build cannot run on an armv7 device). A raw
AF_PACKET socket with a userspace filter needs nothing but root.

The output is a classic libpcap file that :mod:`tcpshape.reader` or wireshark
can read.

Usage:
    tcpshape capture --host 203.0.113.9 --port 12000 --seconds 15 -o cap.pcap
"""

from __future__ import annotations

import argparse
import math
import os
import socket
import struct
import sys
import threading
import time

from .reader import LINKTYPE_ETHERNET, tcp_frame

PACKET_ALL = 0x0003
PCAP_HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET)


def _split_us(ns: int) -> tuple[int, int]:
    return divmod((ns + 500) // 1_000, 1_000_000)


def frame_matches(frame: bytes, server_ip: str, server_port: int) -> bool:
    """True when the frame belongs to this server's TCP conversation.

    Uses the reader's parser, so the filter cannot drift from what ``profile``
    will later see in the same file.
    """
    parsed = tcp_frame(0.0, frame, LINKTYPE_ETHERNET)
    if parsed is None:
        return False
    endpoint = (server_ip, server_port)
    return endpoint in (
        (parsed.src_ip, parsed.src_port),
        (parsed.dst_ip, parsed.dst_port),
    )


class Sniffer(threading.Thread):
    """Writes matching frames to a libpcap file until stopped."""

    def __init__(
        self, path: str, server_ip: str, server_port: int, interface: str | None = None
    ):
        super().__init__(daemon=True)
        self.path = path
        self.server_ip = server_ip
        self.server_port = server_port
        self.interface = interface
        self.stop_flag = threading.Event()
        self.frames = 0
        self.seen = 0
        self.error: str | None = None

    def run(self) -> None:
        af_packet = getattr(socket, "AF_PACKET", None)
        if af_packet is None:  # not Linux: nothing to capture with
            self.error = "AF_PACKET is unavailable on this platform"
            return
        try:
            sock = socket.socket(af_packet, socket.SOCK_RAW, socket.htons(PACKET_ALL))
        except OSError as exc:
            self.error = f"{type(exc).__name__}: {exc} (root/CAP_NET_RAW required)"
            return
        try:
            sock.settimeout(0.25)
            if self.interface:
                sock.bind((self.interface, 0))
            with open(self.path, "wb") as fh:
                fh.write(PCAP_HEADER)
                fh.flush()
                while not self.stop_flag.is_set():
                    try:
                        frame = sock.recv(65535)
                    except TimeoutError:
                        continue
                    except OSError as exc:
                        self.error = f"{type(exc).__name__}: {exc}"
                        break
                    self.seen += 1
                    if not frame_matches(frame, self.server_ip, self.server_port):
                        continue
                    sec, usec = _split_us(time.time_ns())
                    fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
                    fh.write(frame)
                    fh.flush()
                    self.frames += 1
        except OSError as exc:  # the output file cannot be written
            self.error = f"{type(exc).__name__}: {exc}"
        finally:
            # The raw socket must not outlive the thread, even when the file
            # cannot be opened or written.
            sock.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="tcpshape capture", description=__doc__.splitlines()[0]
    )
    parser.add_argument("--host", required=True, help="server IP to filter on")
    parser.add_argument("--port", type=int, required=True, help="server port")
    parser.add_argument("--seconds", type=float, default=15.0, help="capture length")
    parser.add_argument(
        "--interface", default=None, help="interface to bind to (e.g. eth0)"
    )
    parser.add_argument("-o", "--out", default="capture.pcap")
    args = parser.parse_args(argv)
    if not math.isfinite(args.seconds) or args.seconds <= 0:
        parser.error("--seconds must be positive")
    if args.interface == "":
        parser.error("--interface must not be empty")
    if not args.interface:
        print(
            "warning: no --interface set; frames may be recorded twice "
            "on bridged interfaces",
            file=sys.stderr,
        )

    try:
        server_ip = socket.gethostbyname(args.host)
    except OSError as exc:
        print(
            f"capture error: cannot resolve IPv4 host {args.host!r}: {exc}",
            file=sys.stderr,
        )
        return 1
    sniffer = Sniffer(args.out, server_ip, args.port, interface=args.interface)
    sniffer.start()
    try:
        sniffer.join(timeout=args.seconds)
    except KeyboardInterrupt:
        pass  # Ctrl-C ends the capture early, exactly like the timer does
    finally:
        sniffer.stop_flag.set()
        sniffer.join(timeout=5.0)

    if sniffer.is_alive():
        print("capture error: capture thread did not finish", file=sys.stderr)
        return 1
    if sniffer.error:
        print(f"capture error: {sniffer.error}", file=sys.stderr)
        return 1
    if sniffer.frames == 0:
        if sniffer.seen == 0:
            print(
                "warning: no packets arrived on the socket during the capture window",
                file=sys.stderr,
            )
        else:
            print(
                f"warning: {sniffer.seen} frame(s) seen but none matched "
                f"IPv4/TCP over Ethernet for {server_ip}:{args.port} "
                "(ppp/tun/WireGuard/PPPoE interfaces are unsupported)",
                file=sys.stderr,
            )
        return 1
    size = os.path.getsize(args.out) if os.path.exists(args.out) else 0
    print(
        f"captured {sniffer.frames} frame(s) for {server_ip}:{args.port} "
        f"-> {args.out} ({size} bytes)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
