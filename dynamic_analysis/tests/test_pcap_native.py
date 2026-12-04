"""The native capture reader: tshark's four queries, answered from the file.

ROADMAP Step 5 (3 Dec). The captures here are built byte by byte, so each case
is exactly the one named. Where tshark is installed, one test also reads the
same built capture both ways and requires the same summary; the real
measurement, over every capture the sweeps left, is in HANDOFF.
"""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from dynamic_analysis.network_capture import find_tshark, parse_pcap
from dynamic_analysis.pcap_native import (
    client_hello_sni,
    dns_query_name,
    extract_rows,
)


# -- building packets -------------------------------------------------------

def _ipv4(src, dst, proto, body):
    header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0, 64, proto, 0,
                         bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    return header + body


def _ipv6(src_last, dst_last, proto, body):
    src = b"\xfe\x80" + b"\0" * 13 + bytes([src_last])
    dst = b"\x20\x01" + b"\0" * 13 + bytes([dst_last])
    return struct.pack(">IHBB", 0x60000000, len(body), proto, 64) + src + dst + body


def _udp(sport, dport, payload):
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def _tcp(sport, dport, seq, flags, payload=b""):
    return struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0) + payload


def _eth(ip_packet, version=4, vlan=False):
    ethertype = b"\x08\x00" if version == 4 else b"\x86\xdd"
    tag = b"\x81\x00\x00\x05" if vlan else b""
    return b"\x00\x11\x22\x33\x44\x55" + b"\x66\x77\x88\x99\xaa\xbb" + tag + ethertype + ip_packet


def _dns_query(name, response=False, qtype=1):
    flags = 0x8180 if response else 0x0100
    question = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack(">HHHHHH", 0x1234, flags, 1, 0, 0, 0) + question + struct.pack(">HH", qtype, 1)


def _client_hello(server_name):
    sni = server_name.encode()
    server_name_ext = struct.pack(">HBH", len(sni) + 3, 0, len(sni)) + sni
    extensions = (
        struct.pack(">HH", 0x0033, 1200) + b"\x00" * 1200      # a big key share, before the SNI
        + struct.pack(">HH", 0, len(server_name_ext)) + server_name_ext
    )
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00" + struct.pack(">H", 2) + b"\x13\x01"
            + b"\x01\x00" + struct.pack(">H", len(extensions)) + extensions)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def _pcapng(frames, linktype=1):
    def block(kind, body):
        body += b"\0" * (-len(body) % 4)
        total = 12 + len(body)
        return struct.pack("<II", kind, total) + body + struct.pack("<I", total)
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack("<HHI", linktype, 0, 262144))
    for frame in frames:
        out += block(6, struct.pack("<IIIII", 0, 0, 0, len(frame), len(frame)) + frame)
    return out


def _pcap(frames, linktype=1):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype)
    for frame in frames:
        out += struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame
    return out


def _write(data, suffix=".pcapng"):
    path = Path(tempfile.mkdtemp()) / f"capture{suffix}"
    path.write_bytes(data)
    return path


def _corpus_frames():
    hello = _client_hello("c2.example.net")
    first, second = hello[:700], hello[700:]
    http = (b"GET /gate.php?id=7 HTTP/1.1\r\nHost: evil.example.org\r\n"
            b"User-Agent: x\r\n\r\n")
    return [
        _eth(_ipv4("10.0.2.15", "10.0.2.3", 17, _udp(50000, 53, _dns_query("first.example.com")))),
        _eth(_ipv4("10.0.2.3", "10.0.2.15", 17, _udp(53, 50000, _dns_query("first.example.com", True)))),
        _eth(_ipv4("10.0.2.15", "224.0.0.251", 17, _udp(5353, 5353, _dns_query("_googlecast._tcp.local", qtype=12)))),
        _eth(_ipv4("10.0.2.15", "224.0.0.252", 17, _udp(51000, 5355, _dns_query("wpad")))),
        # A TLS ClientHello across two segments, each one twice in a row, the
        # way pktmon records a packet at more than one component. The first
        # one's copy arrives before the second segment, so a reader that
        # appended by arrival rather than by sequence would corrupt it.
        _eth(_ipv4("10.0.2.15", "203.0.113.9", 6, _tcp(49800, 4443, 1000, 0x02))),
        _eth(_ipv4("10.0.2.15", "203.0.113.9", 6, _tcp(49800, 4443, 1001, 0x18, first))),
        _eth(_ipv4("10.0.2.15", "203.0.113.9", 6, _tcp(49800, 4443, 1001, 0x18, first))),
        _eth(_ipv4("10.0.2.15", "203.0.113.9", 6, _tcp(49800, 4443, 1001 + len(first), 0x18, second))),
        _eth(_ipv4("10.0.2.15", "203.0.113.9", 6, _tcp(49800, 4443, 1001 + len(first), 0x18, second))),
        _eth(_ipv4("10.0.2.15", "198.51.100.7", 6, _tcp(49801, 80, 5000, 0x02)), vlan=True),
        _eth(_ipv4("10.0.2.15", "198.51.100.7", 6, _tcp(49801, 80, 5001, 0x18, http)), vlan=True),
        _eth(_ipv4("10.0.2.15", "239.255.255.250", 17, _udp(50123, 1900,
             b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n\r\n"))),
        _eth(_ipv4("10.0.2.15", "239.255.255.250", 17, _udp(1900, 1900,
             b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\r\n"))),
        _eth(_ipv6(1, 2, 6, _tcp(49900, 443, 7, 0x02)), version=6),
        # A SYN-ACK is not an attempt.
        _eth(_ipv4("203.0.113.9", "10.0.2.15", 6, _tcp(4443, 49800, 9000, 0x12))),
    ]


class PieceTests(unittest.TestCase):
    def test_dns_names_and_responses(self):
        self.assertEqual(dns_query_name(_dns_query("a.b.example")), "a.b.example")
        self.assertIsNone(dns_query_name(_dns_query("a.b.example", response=True)))
        # A compression pointer back to the question.
        message = _dns_query("x.example") + b"\xc0\x0c"
        self.assertEqual(dns_query_name(message), "x.example")
        self.assertEqual(dns_query_name(struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\0\0\x02\0\x01"),
                         "<Root>")

    def test_a_pointer_loop_does_not_hang(self):
        loop = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c"
        self.assertIsNone(dns_query_name(loop))

    def test_the_sni_after_a_large_extension(self):
        hello = _client_hello("late.example.com")
        self.assertEqual(client_hello_sni(hello[5:]), "late.example.com")


class ReaderTests(unittest.TestCase):
    def test_the_four_queries(self):
        rows = extract_rows(_write(_pcapng(_corpus_frames())))
        self.assertEqual(rows["error"], "")
        self.assertEqual(rows["dns"], ["first.example.com", "_googlecast._tcp.local", "wpad"])
        self.assertEqual(rows["sni"], ["c2.example.net"],
                         "the name in the second segment, once, though the segment came twice")
        self.assertEqual(rows["http"], [
            ["GET", "evil.example.org", "/gate.php?id=7"],
            ["M-SEARCH", "239.255.255.250:1900", "*"],
        ], "an SSDP NOTIFY from 1900 to 1900 is not a request, as in tshark")
        self.assertEqual(rows["syn"], [["203.0.113.9", "4443"], ["198.51.100.7", "80"]],
                         "IPv4 SYNs only, as tshark's ip.dst rows were; no SYN-ACK")

    def test_a_request_whose_host_header_is_in_the_next_segment(self):
        first = b"POST /upload.php?u=9 HTTP/1.1\r\nUser-Agent: x\r\n"
        second = b"Host: split.example.org\r\nContent-Length: 0\r\n\r\n"
        frames = [
            _eth(_ipv4("10.0.2.15", "198.51.100.8", 6, _tcp(49802, 8080, 100, 0x18, first))),
            _eth(_ipv4("10.0.2.15", "198.51.100.8", 6, _tcp(49802, 8080, 100 + len(first), 0x18, second))),
        ]
        self.assertEqual(extract_rows(_write(_pcapng(frames)))["http"],
                         [["POST", "split.example.org", "/upload.php?u=9"]])

    def test_legacy_pcap_reads_the_same(self):
        frames = _corpus_frames()
        self.assertEqual(extract_rows(_write(_pcap(frames), ".pcap"))["sni"],
                         extract_rows(_write(_pcapng(frames)))["sni"])

    def test_raw_ip_link_type(self):
        packet = _ipv4("10.0.2.15", "10.0.2.3", 17, _udp(50000, 53, _dns_query("raw.example")))
        self.assertEqual(extract_rows(_write(_pcapng([packet], linktype=101)))["dns"], ["raw.example"])

    def test_a_truncated_file_keeps_what_it_read(self):
        data = _pcapng(_corpus_frames())
        rows = extract_rows(_write(data[:-300]))
        self.assertEqual(rows["error"], "")
        self.assertIn("first.example.com", rows["dns"])

    def test_not_a_capture_says_so(self):
        rows = extract_rows(_write(b"MZ\x90\x00" + b"\0" * 64, ".bin"))
        self.assertIn("not a pcap or pcapng", rows["error"])
        summary = parse_pcap(_write(b"MZ\x90\x00" + b"\0" * 64, ".bin"), parser="native")
        self.assertFalse(summary["parsed"])
        self.assertIn("could not be read", summary["note"])

    def test_parse_pcap_native_builds_the_usual_summary(self):
        summary = parse_pcap(_write(_pcapng(_corpus_frames())), parser="native")
        self.assertTrue(summary["parsed"])
        self.assertEqual(summary["parser"], "native")
        self.assertEqual(summary["tls_sni"], ["c2.example.net"])
        self.assertEqual(summary["unusual_ports"], [{"dst": "203.0.113.9", "port": "4443"}])
        self.assertEqual(summary["http_requests"][0],
                         {"method": "GET", "host": "evil.example.org", "uri": "/gate.php?id=7"})

    def test_an_unknown_parser_is_refused(self):
        with self.assertRaises(ValueError):
            parse_pcap(_write(_pcapng([])), parser="scapy")


@unittest.skipIf(find_tshark() is None, "tshark is not installed")
class AgainstTsharkTests(unittest.TestCase):
    def test_the_same_summary_as_tshark(self):
        path = _write(_pcapng(_corpus_frames()))
        ours, theirs = parse_pcap(path, parser="native"), parse_pcap(path, parser="tshark")
        for field in ("dns_queries", "tls_sni", "http_requests", "connections", "unusual_ports"):
            self.assertEqual(ours[field], theirs[field], field)


class SettingTests(unittest.TestCase):
    def test_run_config_keeps_both_as_they_were_unless_set(self):
        from dynamic_analysis.run_config import build_config
        default = build_config(Path("s.exe"), Path("c"), {})
        self.assertEqual((default["capture_backend"], default["pcap_parser"]), ("auto", "tshark"))
        chosen = build_config(Path("s.exe"), Path("c"),
                              {"dynamic_capture_backend": "pktmon", "dynamic_pcap_parser": "native"})
        self.assertEqual((chosen["capture_backend"], chosen["pcap_parser"]), ("pktmon", "native"))

    def test_pktmon_can_be_chosen_where_dumpcap_exists(self):
        from unittest import mock
        from dynamic_analysis.network_capture import PacketCapture, capture_status
        with mock.patch("dynamic_analysis.network_capture.find_dumpcap", return_value=Path("dumpcap.exe")), \
                mock.patch("dynamic_analysis.network_capture.pktmon_available", return_value=True), \
                mock.patch("dynamic_analysis.network_capture.npcap_available", return_value=True):
            status = capture_status(backend="pktmon", parser="native")
            capture = PacketCapture(Path(tempfile.mkdtemp()) / "c.pcapng", backend="pktmon")
            with mock.patch.object(capture, "_start_pktmon", return_value={"started": True}) as pktmon, \
                    mock.patch.object(capture, "_start_dumpcap") as dumpcap:
                capture.start()
        self.assertEqual(status["backend"], "pktmon")
        self.assertTrue(status["available"])
        self.assertEqual(status["parse_note"], "")
        pktmon.assert_called_once()
        dumpcap.assert_not_called()

    def test_pktmon_clears_leftover_filters_before_it_starts(self):
        from unittest import mock
        from dynamic_analysis.network_capture import PacketCapture
        capture = PacketCapture(Path(tempfile.mkdtemp()) / "c.pcapng", backend="pktmon")
        calls = []

        def run(command, **kwargs):
            calls.append(command)
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch("dynamic_analysis.network_capture.pktmon_available", return_value=True), \
                mock.patch("subprocess.run", side_effect=run):
            result = capture.start()
        self.assertEqual(calls[0], ["pktmon", "filter", "remove"])
        self.assertEqual(calls[1][:3], ["pktmon", "start", "--capture"])
        self.assertIn("0", calls[1][calls[1].index("--pkt-size") + 1])
        self.assertTrue(result["started"])
        self.assertTrue(result["filters_cleared"])

    def test_dumpcap_chosen_does_not_fall_back(self):
        from unittest import mock
        from dynamic_analysis.network_capture import PacketCapture
        capture = PacketCapture(Path(tempfile.mkdtemp()) / "c.pcapng", backend="dumpcap")
        with mock.patch("dynamic_analysis.network_capture.find_dumpcap", return_value=None), \
                mock.patch("dynamic_analysis.network_capture.pktmon_available", return_value=True):
            result = capture.start()
        self.assertFalse(result["started"])
        self.assertIn("dumpcap was chosen", result["error"])


if __name__ == "__main__":
    unittest.main()
