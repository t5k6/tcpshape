"""Frame filtering for the on-host capture tool."""

from __future__ import annotations

import socket
import struct
import time

import pytest
from helpers import CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT
from helpers import tcp_frame as build

from tcpshape import sniffer
from tcpshape.reader import ipv4_offset
from tcpshape.sniffer import _split_us, frame_matches, main


def test_matches_both_directions():
    c2s = build(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, 0x02)
    s2c = build(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, 0x12)

    assert frame_matches(c2s, SERVER_IP, SERVER_PORT)
    assert frame_matches(s2c, SERVER_IP, SERVER_PORT)


def test_ignores_other_hosts_and_ports():
    other_host = build(CLIENT_IP, "198.51.100.7", CLIENT_PORT, SERVER_PORT, 0x02)
    other_port = build(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT + 1, 0x02)

    assert not frame_matches(other_host, SERVER_IP, SERVER_PORT)
    assert not frame_matches(other_port, SERVER_IP, SERVER_PORT)


def test_ignores_non_tcp_and_truncated_frames():
    udp = build(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, 0x02)
    udp = udp[:23] + b"\x11" + udp[24:]  # protocol byte -> UDP

    assert not frame_matches(udp, SERVER_IP, SERVER_PORT)
    assert not frame_matches(b"\x00" * 10, SERVER_IP, SERVER_PORT)


def test_vlan_tag_is_skipped():
    inner = build(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, 0x02)
    tagged = inner[:12] + struct.pack("!HH", 0x8100, 1) + inner[12:]

    assert ipv4_offset(tagged) == 18
    assert frame_matches(tagged, SERVER_IP, SERVER_PORT)


class _FakeSocket:
    """Stands in for the raw AF_PACKET socket; records whether it was closed."""

    def __init__(self, frames=(), bind_error=False) -> None:
        self.closed = False
        self._frames = list(frames)
        self.bound = None
        self._bind_error = bind_error

    def settimeout(self, _timeout: float) -> None:
        pass

    def bind(self, addr) -> None:
        if self._bind_error:
            raise OSError(19, "No such device")
        self.bound = addr

    def recv(self, _size: int) -> bytes:
        if self._frames:
            return self._frames.pop(0)
        time.sleep(0.005)  # a real socket blocks; do not spin
        raise TimeoutError

    def close(self) -> None:
        self.closed = True


def test_socket_is_closed_when_the_output_file_fails(tmp_path, monkeypatch):
    """A failed open() must not leak the raw socket (it needs root to get one)."""
    fake = _FakeSocket()
    monkeypatch.setattr(sniffer.socket, "socket", lambda *a, **k: fake)
    # AF_PACKET exists only on Linux; the thread bails out before the socket
    # otherwise, which would make this test vacuous on other platforms.
    monkeypatch.setattr(sniffer.socket, "AF_PACKET", 17, raising=False)

    target = tmp_path / "missing-dir" / "cap.pcap"
    thread = sniffer.Sniffer(str(target), SERVER_IP, SERVER_PORT)
    thread.stop_flag.set()
    thread.run()

    assert fake.closed
    assert thread.error is not None


def test_split_us_boundaries():
    assert _split_us(999_999_499) == (0, 999_999)
    assert _split_us(999_999_500) == (1, 0)
    assert _split_us(1_700_000_000_999_999_900) == (1_700_000_001, 0)


def test_bind_and_interface(tmp_path, monkeypatch):
    fake = _FakeSocket(
        frames=[build(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, 0x02)]
    )
    monkeypatch.setattr(sniffer.socket, "socket", lambda *a, **k: fake)
    monkeypatch.setattr(sniffer.socket, "AF_PACKET", 17, raising=False)
    thread = sniffer.Sniffer(
        str(tmp_path / "c.pcap"), SERVER_IP, SERVER_PORT, interface="eth0"
    )
    thread.start()
    deadline = time.monotonic() + 2.0
    while thread.frames < 1 and time.monotonic() < deadline:
        time.sleep(0.005)
    thread.stop_flag.set()
    thread.join(timeout=2)
    assert not thread.is_alive()
    assert fake.bound == ("eth0", 0)
    assert thread.frames == 1
    assert fake.closed
    assert (tmp_path / "c.pcap").stat().st_size > 24


def test_bind_failure_no_file(tmp_path, monkeypatch):
    fake = _FakeSocket(bind_error=True)
    monkeypatch.setattr(sniffer.socket, "socket", lambda *a, **k: fake)
    monkeypatch.setattr(sniffer.socket, "AF_PACKET", 17, raising=False)
    target = tmp_path / "c.pcap"
    thread = sniffer.Sniffer(str(target), SERVER_IP, SERVER_PORT, interface="nope0")
    thread.run()
    assert fake.closed and thread.error is not None and not target.exists()


def test_main_dns_failure(tmp_path, monkeypatch, capsys):
    def boom(_h):
        raise socket.gaierror("no")

    monkeypatch.setattr(sniffer.socket, "gethostbyname", boom)
    rc = main(
        [
            "--host",
            "x.invalid",
            "--port",
            "12000",
            "--interface",
            "eth0",
            "-o",
            str(tmp_path / "c.pcap"),
        ]
    )
    assert rc == 1
    assert "Traceback" not in capsys.readouterr().err


def test_main_bad_seconds():
    with pytest.raises(SystemExit):
        main(["--host", "127.0.0.1", "--port", "12000", "--seconds", "0"])


def test_main_immediate_failure_fast(tmp_path, monkeypatch, capsys):
    fake = _FakeSocket(bind_error=True)
    monkeypatch.setattr(sniffer.socket, "socket", lambda *a, **k: fake)
    monkeypatch.setattr(sniffer.socket, "AF_PACKET", 17, raising=False)
    monkeypatch.setattr(sniffer.socket, "gethostbyname", lambda _h: SERVER_IP)
    start = time.monotonic()
    rc = main(
        [
            "--host",
            "x",
            "--port",
            "12000",
            "--seconds",
            "5",
            "--interface",
            "nope0",
            "-o",
            str(tmp_path / "c.pcap"),
        ]
    )
    assert rc == 1
    assert time.monotonic() - start < 2.0
    assert "capture error" in capsys.readouterr().err


def test_crossed_endpoint_does_not_match():
    """IP and port must match on the same endpoint, not independently."""
    crossed = build(SERVER_IP, CLIENT_IP, 443, SERVER_PORT, 0x12)
    assert not frame_matches(crossed, SERVER_IP, SERVER_PORT)
    crossed2 = build(CLIENT_IP, SERVER_IP, CLIENT_PORT, 443, 0x02)
    # destination is CLIENT_IP:443 -> not the requested endpoint
    wrong = build("10.0.0.5", SERVER_IP, CLIENT_PORT, 443, 0x02)
    assert not frame_matches(wrong, SERVER_IP, SERVER_PORT)
    assert not frame_matches(crossed2, SERVER_IP, SERVER_PORT)


def test_main_seen_but_none_matched(tmp_path, monkeypatch, capsys):
    other = build(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT + 1, 0x02)
    fake = _FakeSocket(frames=[other])
    monkeypatch.setattr(sniffer.socket, "socket", lambda *a, **k: fake)
    monkeypatch.setattr(sniffer.socket, "AF_PACKET", 17, raising=False)
    monkeypatch.setattr(sniffer.socket, "gethostbyname", lambda _h: SERVER_IP)
    rc = main(
        [
            "--host",
            "x",
            "--port",
            "12000",
            "--seconds",
            "0.2",
            "--interface",
            "eth0",
            "-o",
            str(tmp_path / "c.pcap"),
        ]
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "none matched" in err


def test_main_no_packets_at_all(tmp_path, monkeypatch, capsys):
    fake = _FakeSocket(frames=[])
    monkeypatch.setattr(sniffer.socket, "socket", lambda *a, **k: fake)
    monkeypatch.setattr(sniffer.socket, "AF_PACKET", 17, raising=False)
    monkeypatch.setattr(sniffer.socket, "gethostbyname", lambda _h: SERVER_IP)
    rc = main(
        [
            "--host",
            "x",
            "--port",
            "12000",
            "--seconds",
            "0.2",
            "--interface",
            "eth0",
            "-o",
            str(tmp_path / "c.pcap"),
        ]
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "no packets arrived" in err


def test_main_without_interface_warns_and_does_not_bind(tmp_path, monkeypatch, capsys):
    fake = _FakeSocket(frames=[])
    monkeypatch.setattr(sniffer.socket, "socket", lambda *a, **k: fake)
    monkeypatch.setattr(sniffer.socket, "AF_PACKET", 17, raising=False)
    monkeypatch.setattr(sniffer.socket, "gethostbyname", lambda _h: SERVER_IP)
    rc = main(
        [
            "--host",
            "x",
            "--port",
            "12000",
            "--seconds",
            "0.2",
            "-o",
            str(tmp_path / "c.pcap"),
        ]
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "no --interface" in err
    assert fake.bound is None


def test_main_empty_interface_is_usage_error():
    with pytest.raises(SystemExit) as exc:
        main(["--host", "127.0.0.1", "--port", "12000", "--interface", ""])
    assert exc.value.code == 2


def test_main_nonfinite_seconds_rejected():
    with pytest.raises(SystemExit):
        main(["--host", "127.0.0.1", "--port", "12000", "--seconds", "inf"])


def test_main_matching_frame_returns_zero(tmp_path, monkeypatch, capsys):
    fake = _FakeSocket(
        frames=[build(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, 0x02)]
    )
    monkeypatch.setattr(sniffer.socket, "socket", lambda *a, **k: fake)
    monkeypatch.setattr(sniffer.socket, "AF_PACKET", 17, raising=False)
    monkeypatch.setattr(sniffer.socket, "gethostbyname", lambda _h: SERVER_IP)
    rc = main(
        [
            "--host",
            "x",
            "--port",
            "12000",
            "--seconds",
            "0.3",
            "--interface",
            "eth0",
            "-o",
            str(tmp_path / "c.pcap"),
        ]
    )
    assert rc == 0
    assert "captured 1 frame" in capsys.readouterr().out
