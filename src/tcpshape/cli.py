"""One console entry point: ``tcpshape profile`` and ``tcpshape capture``.

The two commands share a binary because they are two halves of the same job, and
because a package called after its purpose should not ship two differently
named scripts.
"""

from __future__ import annotations

import sys

from . import __version__, profile, sniffer

USAGE = """usage: tcpshape <command> [options]
  tcpshape --version

commands:
  profile   classify the handshakes in a pcap/pcapng file
  capture   capture TCP traffic on this host (needs root/CAP_NET_RAW)

Run `tcpshape <command> --help` for the options of either command.
"""

COMMANDS = {"profile": profile.main, "capture": sniffer.main}


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in ("-V", "--version"):
        print(f"tcpshape {__version__}")
        return 0
    if not args or args[0] in ("-h", "--help"):
        print(USAGE, end="")
        return 0 if args else 2
    command, rest = args[0], args[1:]
    if command not in COMMANDS:
        print(f"tcpshape: unknown command {command!r}\n", file=sys.stderr)
        print(USAGE, end="", file=sys.stderr)
        return 2
    return COMMANDS[command](rest)


if __name__ == "__main__":
    raise SystemExit(main())
