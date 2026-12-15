# Contributing

Bug reports and pull requests are welcome. This project is small on purpose:
standard library only, no runtime dependencies, one concern per module.

## Development setup

Requires [uv](https://docs.astral.sh/uv/) (or any Python 3.10+ environment).

```sh
uv sync --extra dev      # or: python -m venv .venv && .venv/bin/pip install -e ".[dev]"
uv run pytest -q
uv run ruff check .
uv run ruff format --check .
```

`pyproject.toml` is the single source of truth for the Python floor (3.10), the
Ruff rule set and the pytest configuration. CI runs `ruff check`,
`ruff format --check` and `pytest` on 3.10 through 3.14 for Linux and Windows.

## What to change where

| module | responsibility |
|---|---|
| `src/tcpshape/reader.py` | capture formats, link layers, frame parsing, per-connection grouping |
| `src/tcpshape/profile.py` | timing/shape description of one connection, table and JSON output |
| `src/tcpshape/sniffer.py` | Linux `AF_PACKET` capture to a libpcap file |
| `src/tcpshape/cli.py` | the single `tcpshape` entry point that dispatches to the two commands |

## Guidelines

* **No dependencies.** Everything the package needs is in the standard library.
  A capture of tens of megabytes must stay bounded in memory for `iter_frames`.
* **Shape, not protocol.** `profile.py` must not learn about application
  protocols. Protocol meaning belongs in the caller's `classify=` callback.
* **Fail soft where the wire is untrustworthy.** A malformed capture raises
  `CaptureError`; a recoverable defect warns with `CaptureWarning` and keeps the
  records read so far.
* **Tests carry their traffic.** Build frames with `tests/helpers.py`; never
  commit a real capture (`*.pcap`/`*.pcapng` are ignored for that reason).
* Every user-visible behaviour needs a test: exit codes, warnings, and the
  verdict vocabulary are all part of the contract.
* Keep the table and JSON output stable — people pipe it into `jq` and dashboards.

## Submitting

1. Open an issue for anything larger than a bug fix, so the shape of the change
   can be agreed first.
2. One topic per pull request; keep unrelated formatting out of it.
3. Make sure `uv run pytest -q`, `ruff check .` and `ruff format --check .` pass.
4. Describe what you verified (a capture, a device, a Python version).
