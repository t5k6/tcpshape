"""Shape classification: who spoke first, how fast, how the exchange ended."""

from __future__ import annotations

import json

from helpers import (
    ACK,
    CLIENT_PORT,
    FIN,
    RST,
    SERVER_IP,
    SERVER_PORT,
    SYN,
    client_frame,
    server_frame,
    write_pcap,
)

from tcpshape.profile import main, profile_connection, render
from tcpshape.reader import collect_connections

GREETING_SIZE = 16  # this fixture protocol greets with 16 bytes


def _profile(tmp_path, packets, **kwargs):
    pcap = write_pcap(tmp_path / "c.pcap", packets)
    (conn,) = collect_connections(pcap, **kwargs)
    return profile_connection(conn, greeting_size=GREETING_SIZE)


class TestServerFirst:
    def test_timings_come_from_the_wire(self, tmp_path, handshake):
        p = _profile(tmp_path, handshake())

        assert p.syn_seen is True
        assert p.first_speaker == "server"
        assert p.connect_ms == 20.0
        assert p.hello_ms == 30.0
        assert p.probe_ms == 60.0
        assert p.probe_before_hello is False
        assert p.close == "fin"
        assert p.verdict == "greeted_and_replied"  # replied, then closed
        assert p.bytes_client == 46
        assert p.bytes_server == 36

    def test_greeting_then_close_without_a_reply(self, tmp_path):
        packets = [
            (0.0, client_frame(SYN, ident=1)),
            (0.02, server_frame(SYN | ACK, ident=2)),
            (0.05, server_frame(ACK, bytes(range(16)), ident=3)),
            (0.09, server_frame(FIN | ACK, ident=4)),
        ]

        p = _profile(tmp_path, packets)

        assert p.close == "fin"
        assert p.verdict == "greeted_then_fin"
        assert p.bytes_server == 16

    def test_reply_without_close_is_reported_as_replied(self, tmp_path, handshake):
        p = _profile(tmp_path, handshake(close=None))

        assert p.verdict == "greeted_and_replied"
        assert p.close is None

    def test_greeting_then_silence(self, tmp_path):
        packets = [
            (0.0, client_frame(SYN, ident=1)),
            (0.02, server_frame(SYN | ACK, ident=2)),
            (0.05, server_frame(ACK, bytes(range(16)), ident=3)),
            (0.06, client_frame(ACK, b"\x01" * 26, ident=4)),
        ]

        p = _profile(tmp_path, packets)

        assert p.verdict == "greeted_then_silent"
        assert p.close is None


class TestClientFirst:
    def test_probe_before_hello_is_flagged(self, tmp_path):
        packets = [
            (0.0, client_frame(SYN, ident=1)),
            (0.02, server_frame(SYN | ACK, ident=2)),
            (0.04, client_frame(ACK, b"\x61" * 40, ident=3)),
            (0.20, server_frame(ACK, bytes(range(16)), ident=4, seq=5001)),
            (0.22, server_frame(ACK, b"\x02" * 20, ident=5, seq=5017)),
        ]

        p = _profile(tmp_path, packets)

        assert p.first_speaker == "client"
        assert p.probe_before_hello is True
        assert p.probe_ms == 40.0
        assert p.hello_ms == 180.0
        assert p.verdict == "greeted_after_client"

    def test_client_speaks_and_server_never_does(self, tmp_path):
        packets = [
            (0.0, client_frame(SYN, ident=1)),
            (0.02, server_frame(SYN | ACK, ident=2)),
            (0.04, client_frame(ACK, b"\x61" * 40, ident=3)),
            (1.00, client_frame(FIN | ACK, ident=4)),
        ]

        p = _profile(tmp_path, packets)

        assert p.first_speaker == "client"
        assert p.verdict == "client_first_closed"
        assert p.close == "fin"


class TestNoServerResponse:
    def test_silent_with_reset(self, tmp_path):
        packets = [
            (0.0, client_frame(SYN, ident=1)),
            (0.02, server_frame(SYN | ACK, ident=2)),
            (0.30, server_frame(RST, ident=3)),
        ]

        p = _profile(tmp_path, packets)

        assert p.first_speaker == "silent"
        assert p.hello_ms is None
        assert p.verdict == "silent_rst"

    def test_silent_without_close(self, tmp_path):
        packets = [
            (0.0, client_frame(SYN, ident=1)),
            (0.02, server_frame(SYN | ACK, ident=2)),
        ]

        p = _profile(tmp_path, packets)

        assert p.verdict == "silent"


class TestPadding:
    def test_padding_only_ack_is_not_a_server_payload(self, tmp_path):
        """Every frame padded to 60 bytes must still read as "silent"."""
        packets = [
            (0.0, client_frame(SYN, ident=1, pad=True)),
            (0.02, server_frame(SYN | ACK, ident=2, pad=True)),
        ]
        p = _profile(tmp_path, packets)

        assert p.first_speaker == "silent"
        assert p.verdict == "silent"
        assert p.bytes_server == 0


class TestMidStream:
    def test_connection_without_syn_has_no_timings(self, tmp_path):
        packets = [
            (1.0, server_frame(ACK, b"\x07" * 24, ident=1)),
            (1.1, client_frame(ACK, b"\x08" * 24, ident=2)),
        ]

        p = _profile(tmp_path, packets)

        assert p.syn_seen is False
        assert p.connect_ms is None
        assert p.hello_ms is None
        assert p.verdict == "mid_stream"


class TestClassifier:
    def test_classifier_finding_is_attached(self, tmp_path, handshake):
        pcap = write_pcap(tmp_path / "c.pcap", handshake())
        (conn,) = collect_connections(pcap)

        p = profile_connection(conn, classify=lambda c: "app:login_ok")

        assert p.finding == "app:login_ok"

    def test_a_failing_classifier_never_breaks_the_report(self, tmp_path, handshake):
        pcap = write_pcap(tmp_path / "c.pcap", handshake())
        (conn,) = collect_connections(pcap)

        def boom(_conn):
            raise RuntimeError("adapter bug")

        p = profile_connection(conn, classify=boom)

        assert p.finding is None
        assert p.verdict == "greeted_and_replied"


class TestCli:
    def test_table_and_json(self, tmp_path, handshake, capsys):
        pcap = write_pcap(tmp_path / "cli.pcap", handshake())
        out = tmp_path / "out.json"

        rc = main([str(pcap), "--port", str(SERVER_PORT), "--json", str(out)])

        assert rc == 0
        assert "verdict" in capsys.readouterr().out
        rows = json.loads(out.read_text(encoding="utf-8"))
        assert rows[0]["server"] == f"{SERVER_IP}:{SERVER_PORT}"
        assert rows[0]["client_port"] == CLIENT_PORT
        assert rows[0]["verdict"] == "greeted_and_replied"

    def test_greeting_size_flag_takes_the_reply_out_of_play(
        self, tmp_path, handshake, capsys
    ):
        pcap = write_pcap(tmp_path / "g.pcap", handshake())

        rc = main([str(pcap), "--greeting-size", "64"])

        assert rc == 0
        out = capsys.readouterr().out
        assert "greeted_then_fin" in out
        assert "greeted_and_replied" not in out

    def test_missing_file_is_clean_error(self, tmp_path, capsys):
        rc = main([str(tmp_path / "nope.pcap")])
        assert rc == 1
        assert "Traceback" not in capsys.readouterr().err

    def test_unwritable_json_is_clean_error(self, tmp_path, handshake, capsys):
        pcap = write_pcap(tmp_path / "g.pcap", handshake())
        rc = main([str(pcap), "--json", str(tmp_path / "missing" / "o.json")])
        assert rc == 1
        assert "Traceback" not in capsys.readouterr().err

    def test_no_connections_is_an_error_exit(self, tmp_path):
        pcap = write_pcap(tmp_path / "empty.pcap", [])
        assert main([str(pcap)]) == 1

    def test_render_includes_the_header(self, tmp_path, handshake):
        pcap = write_pcap(tmp_path / "c.pcap", handshake())
        (conn,) = collect_connections(pcap)
        table = render([profile_connection(conn)])
        assert "connect_ms" in table.splitlines()[0]


warnings = __import__("warnings")


class TestCliExtra:
    def test_non_capture_file_is_clean(self, tmp_path, capsys):
        junk = tmp_path / "junk.bin"
        junk.write_bytes(b"not a capture at all, really not" * 4)
        assert main([str(junk)]) == 1
        err = capsys.readouterr().err
        assert "Traceback" not in err and str(junk.name) in err

    def test_two_truncated_files_two_warnings(self, tmp_path, handshake, capsys):
        paths = []
        for name in ("a.pcap", "b.pcap"):
            p = write_pcap(tmp_path / name, handshake())
            p.write_bytes(p.read_bytes()[:-5])
            paths.append(str(p))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            rc = main(paths)
        captured = capsys.readouterr()
        assert rc == 0
        assert captured.err.count(": truncated") == 2
        assert "a.pcap" in captured.err and "b.pcap" in captured.err
        assert "verdict" in captured.out
