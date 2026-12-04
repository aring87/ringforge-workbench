"""The four things the pipeline reads from a capture, without tshark.

ROADMAP Step 5 (3 Dec): Npcap and Wireshark cannot ship, and `pktmon`, which
is built into Windows, can capture instead. But capturing was never the whole
dependency. `network_capture.parse_pcap` read every capture through **tshark**,
four queries, and without Wireshark a capture was kept and never read: no DNS,
no SNI, no HTTP and no connections reached the scorer.

This reads pcap and pcapng itself and answers the same four questions, in the
shape `parse_pcap` builds from tshark's rows:

* **DNS questions** (`dns.flags.response == 0`, first `dns.qry.name`): DNS on
  port 53 over UDP and TCP, and mDNS (5353) and LLMNR (5355), which tshark
  reads with the same fields.
* **TLS SNI** (`tls.handshake.type == 1`): a ClientHello's server name,
  reassembled across TCP segments, as tshark does. A modern ClientHello with
  a post-quantum key share is over 1,500 bytes, and the extension order is
  randomised, so the name is often in the second segment.
* **HTTP requests** (`http.request`: method, Host, URI): over TCP, and SSDP
  over UDP 1900, which tshark dissects as HTTP.
* **TCP connection attempts** (SYN without ACK: `ip.dst`, `tcp.dstport`):
  **IPv4 only**, as tshark's rows were, since an IPv6 SYN has no `ip.dst`.

Where tshark's answer depends on which ports it registers a dissector on, this
reads by content instead, on any port. A difference that makes is measured and
recorded in HANDOFF rather than assumed (see `compare_pcap_parsers.py`).

Nothing here raises on a malformed or truncated capture: a packet that cannot
be read is skipped and counted, and a file that cannot be read says so.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, BinaryIO, Iterator, Optional

#: tshark's DNS dissector covers these, and mDNS and LLMNR use its fields.
DNS_PORTS = frozenset({53, 5353, 5355})
#: SSDP, which tshark dissects as HTTP over UDP.
SSDP_PORT = 1900

HTTP_METHODS = (b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"PATCH",
                b"CONNECT", b"TRACE", b"M-SEARCH", b"NOTIFY", b"SUBSCRIBE",
                b"UNSUBSCRIBE", b"PROPFIND", b"PROPPATCH", b"MKCOL", b"COPY",
                b"MOVE", b"LOCK", b"UNLOCK", b"SEARCH")

#: How much of a client's first flight is buffered looking for a complete
#: ClientHello or request header. A ClientHello is at most a few kilobytes.
_MAX_BUFFER = 64 * 1024

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_RAW_ALT = (12, 14)
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228
LINKTYPE_IPV6 = 229
LINKTYPE_LINUX_SLL2 = 276


class CaptureError(ValueError):
    """The file is not a pcap or pcapng this can read."""


# ---------------------------------------------------------------------------
# Files: pcap and pcapng
# ---------------------------------------------------------------------------

def iter_frames(handle: BinaryIO) -> Iterator[tuple[int, bytes]]:
    """(link type, frame bytes) for every packet in the file, in order."""
    head = handle.read(4)
    if len(head) < 4:
        raise CaptureError("file is too short to be a capture")
    handle.seek(0)
    if head == b"\x0a\x0d\x0d\x0a":
        yield from _iter_pcapng(handle)
        return
    magic_le = struct.unpack("<I", head)[0]
    if magic_le in (0xA1B2C3D4, 0xA1B23C4D):
        yield from _iter_pcap(handle, "<")
    elif magic_le in (0xD4C3B2A1, 0x4D3CB2A1):
        yield from _iter_pcap(handle, ">")
    else:
        raise CaptureError(f"not a pcap or pcapng file (magic 0x{magic_le:08x})")


def _iter_pcap(handle: BinaryIO, order: str) -> Iterator[tuple[int, bytes]]:
    header = handle.read(24)
    if len(header) < 24:
        raise CaptureError("pcap header truncated")
    linktype = struct.unpack(order + "I", header[20:24])[0] & 0x0FFFFFFF
    while True:
        record = handle.read(16)
        if len(record) < 16:
            return
        incl_len = struct.unpack(order + "I", record[8:12])[0]
        if incl_len > 0x4000000:
            return  # a corrupt length; nothing after it can be trusted
        data = handle.read(incl_len)
        if len(data) < incl_len:
            return
        yield linktype, data


def _iter_pcapng(handle: BinaryIO) -> Iterator[tuple[int, bytes]]:
    order = "<"
    interfaces: list[tuple[int, int]] = []  # (linktype, snaplen)
    while True:
        head = handle.read(8)
        if len(head) < 8:
            return
        block_type_raw = head[:4]
        if block_type_raw == b"\x0a\x0d\x0d\x0a":
            bom = handle.read(4)
            if len(bom) < 4:
                return
            order = "<" if struct.unpack("<I", bom)[0] == 0x1A2B3C4D else ">"
            total = struct.unpack(order + "I", head[4:8])[0]
            if total < 16:
                return
            handle.seek(total - 12, 1)
            interfaces = []
            continue
        block_type, total = struct.unpack(order + "II", head)
        if total < 12 or total > 0x4000000:
            return
        body = handle.read(total - 8)
        if len(body) < total - 8:
            return
        body = body[:-4]  # the trailing copy of the length
        if block_type == 1:  # Interface Description Block
            if len(body) >= 8:
                linktype, _, snaplen = struct.unpack(order + "HHI", body[:8])
                interfaces.append((linktype, snaplen))
        elif block_type == 6:  # Enhanced Packet Block
            if len(body) < 20:
                continue
            interface_id, _, _, caplen, _ = struct.unpack(order + "IIIII", body[:20])
            if interface_id >= len(interfaces):
                continue
            yield interfaces[interface_id][0], body[20:20 + caplen]
        elif block_type == 3:  # Simple Packet Block
            if not interfaces or len(body) < 4:
                continue
            original = struct.unpack(order + "I", body[:4])[0]
            snaplen = interfaces[0][1] or original
            yield interfaces[0][0], body[4:4 + min(original, snaplen)]
        elif block_type == 2:  # Packet Block, obsolete
            if len(body) < 20:
                continue
            interface_id = struct.unpack(order + "H", body[:2])[0]
            caplen = struct.unpack(order + "I", body[12:16])[0]
            if interface_id < len(interfaces):
                yield interfaces[interface_id][0], body[20:20 + caplen]


# ---------------------------------------------------------------------------
# Layers: link, IP, TCP/UDP
# ---------------------------------------------------------------------------

def _network_layer(linktype: int, frame: bytes) -> Optional[tuple[int, bytes]]:
    """(IP version, IP packet) for a frame, or None."""
    if linktype == LINKTYPE_ETHERNET:
        if len(frame) < 14:
            return None
        offset = 12
        ethertype = struct.unpack(">H", frame[offset:offset + 2])[0]
        offset += 2
        while ethertype in (0x8100, 0x88A8, 0x9100) and len(frame) >= offset + 4:
            ethertype = struct.unpack(">H", frame[offset + 2:offset + 4])[0]
            offset += 4
        payload = frame[offset:]
    elif linktype in (LINKTYPE_RAW, LINKTYPE_IPV4, LINKTYPE_IPV6) or linktype in LINKTYPE_RAW_ALT:
        payload = frame
        ethertype = None
    elif linktype == LINKTYPE_NULL:
        if len(frame) < 4:
            return None
        payload = frame[4:]
        ethertype = None
    elif linktype == LINKTYPE_LINUX_SLL:
        if len(frame) < 16:
            return None
        ethertype = struct.unpack(">H", frame[14:16])[0]
        payload = frame[16:]
    elif linktype == LINKTYPE_LINUX_SLL2:
        if len(frame) < 20:
            return None
        ethertype = struct.unpack(">H", frame[0:2])[0]
        payload = frame[20:]
    else:
        return None
    if not payload:
        return None
    if ethertype is not None and ethertype not in (0x0800, 0x86DD):
        return None
    version = payload[0] >> 4
    if version not in (4, 6):
        return None
    return version, payload


class Segment:
    __slots__ = ("version", "src", "dst", "proto", "sport", "dport", "flags", "seq", "payload")

    def __init__(self, version, src, dst, proto, sport, dport, flags, seq, payload):
        self.version, self.src, self.dst, self.proto = version, src, dst, proto
        self.sport, self.dport, self.flags, self.seq, self.payload = sport, dport, flags, seq, payload


def _ipv4_text(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


def _ipv6_text(raw: bytes) -> str:
    import ipaddress
    return str(ipaddress.IPv6Address(raw))


def _transport(version: int, packet: bytes) -> Optional[Segment]:
    if version == 4:
        if len(packet) < 20:
            return None
        ihl = (packet[0] & 0x0F) * 4
        if ihl < 20 or len(packet) < ihl:
            return None
        total = struct.unpack(">H", packet[2:4])[0]
        if total >= ihl:
            packet = packet[:total]  # drop link-layer padding
        fragment = struct.unpack(">H", packet[6:8])[0]
        if fragment & 0x1FFF:
            return None  # a later fragment: no transport header
        proto = packet[9]
        src, dst = _ipv4_text(packet[12:16]), _ipv4_text(packet[16:20])
        body = packet[ihl:]
    else:
        if len(packet) < 40:
            return None
        proto = packet[6]
        src, dst = _ipv6_text(packet[8:24]), _ipv6_text(packet[24:40])
        payload_length = struct.unpack(">H", packet[4:6])[0]
        body = packet[40:40 + payload_length] if payload_length else packet[40:]
        hops = 0
        while proto in (0, 43, 44, 51, 60) and hops < 8:
            hops += 1
            if len(body) < 8:
                return None
            if proto == 44:
                if struct.unpack(">H", body[2:4])[0] & 0xFFF8:
                    return None
                proto, body = body[0], body[8:]
            elif proto == 51:
                proto, body = body[0], body[(body[1] + 2) * 4:]
            else:
                proto, body = body[0], body[(body[1] + 1) * 8:]
    if proto == 6:
        if len(body) < 20:
            return None
        sport, dport, seq = struct.unpack(">HHI", body[:8])
        offset = (body[12] >> 4) * 4
        if offset < 20:
            return None
        return Segment(version, src, dst, 6, sport, dport, body[13], seq, body[offset:])
    if proto == 17:
        if len(body) < 8:
            return None
        sport, dport, length = struct.unpack(">HHH", body[:6])
        payload = body[8:length] if length >= 8 else body[8:]
        return Segment(version, src, dst, 17, sport, dport, 0, 0, payload)
    return None


# ---------------------------------------------------------------------------
# Application layer
# ---------------------------------------------------------------------------

def _dns_name(message: bytes, offset: int) -> Optional[str]:
    labels: list[str] = []
    jumps = 0
    while True:
        if offset >= len(message):
            return None
        length = message[offset]
        if length == 0:
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(message) or jumps > 16:
                return None
            offset = ((length & 0x3F) << 8) | message[offset + 1]
            jumps += 1
            continue
        if length & 0xC0:
            return None
        label = message[offset + 1:offset + 1 + length]
        if len(label) < length:
            return None
        labels.append(label.decode("utf-8", errors="replace"))
        offset += 1 + length
    return ".".join(labels) if labels else "<Root>"


def dns_query_name(message: bytes) -> Optional[str]:
    """The first question's name of a DNS query (QR clear), else None."""
    if len(message) < 12:
        return None
    flags, qdcount = struct.unpack(">HH", message[2:6])
    if flags & 0x8000 or qdcount == 0:
        return None
    return _dns_name(message, 12)


def _handshake_bytes(stream: bytes) -> Optional[bytes]:
    """The first handshake message, from however many TLS records carry it.
    None while more bytes are needed; b"" when the stream is not TLS."""
    message = b""
    offset = 0
    while True:
        if len(stream) < offset + 5:
            return None
        content_type, major = stream[offset], stream[offset + 1]
        if content_type != 0x16 or major != 3:
            return b""
        length = struct.unpack(">H", stream[offset + 3:offset + 5])[0]
        if len(stream) < offset + 5 + length:
            return None
        message += stream[offset + 5:offset + 5 + length]
        offset += 5 + length
        if len(message) >= 4:
            needed = 4 + int.from_bytes(message[1:4], "big")
            if len(message) >= needed:
                return message[:needed]


def client_hello_sni(handshake: bytes) -> Optional[str]:
    """The server name in a ClientHello handshake message, else None."""
    if len(handshake) < 4 or handshake[0] != 1:
        return None
    body = handshake[4:]
    try:
        offset = 2 + 32
        offset += 1 + body[offset]                                         # session id
        offset += 2 + struct.unpack(">H", body[offset:offset + 2])[0]      # cipher suites
        offset += 1 + body[offset]                                         # compression
        if offset + 2 > len(body):
            return None
        end = offset + 2 + struct.unpack(">H", body[offset:offset + 2])[0]
        offset += 2
        while offset + 4 <= min(end, len(body)):
            ext_type, ext_len = struct.unpack(">HH", body[offset:offset + 4])
            data = body[offset + 4:offset + 4 + ext_len]
            offset += 4 + ext_len
            if ext_type != 0:
                continue
            position = 2
            while position + 3 <= len(data):
                name_type = data[position]
                name_len = struct.unpack(">H", data[position + 1:position + 3])[0]
                name = data[position + 3:position + 3 + name_len]
                if name_type == 0 and name:
                    return name.decode("utf-8", errors="replace")
                position += 3 + name_len
            return None
    except (IndexError, struct.error):
        return None
    return None


def _http_request(head: bytes) -> Optional[tuple[str, str, str]]:
    """(method, host, uri) of an HTTP request head, or None."""
    line_end = head.find(b"\r\n")
    first = head[:line_end if line_end >= 0 else len(head)]
    parts = first.split(b" ")
    if len(parts) < 3 or parts[0] not in HTTP_METHODS or not parts[-1].startswith(b"HTTP/"):
        return None
    method = parts[0].decode("ascii", errors="replace")
    uri = b" ".join(parts[1:-1]).decode("utf-8", errors="replace")
    host = ""
    for line in head[line_end + 2:].split(b"\r\n") if line_end >= 0 else []:
        if not line:
            break
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"host":
            host = value.strip().decode("utf-8", errors="replace")
            break
    return method, host, uri


def _starts_like_http(payload: bytes) -> bool:
    space = payload.find(b" ", 0, 16)
    return space > 0 and payload[:space] in HTTP_METHODS


class _Flow:
    """A client's bytes to a server, in sequence order, until one message is
    complete. Retransmitted and duplicated segments -- pktmon records a packet
    once per component it passes -- are dropped by sequence number."""

    __slots__ = ("kind", "buffer", "next_seq", "pending", "done")

    def __init__(self, kind: str, seq: int, payload: bytes):
        self.kind = kind
        self.buffer = bytearray(payload)
        self.next_seq = (seq + len(payload)) & 0xFFFFFFFF
        self.pending: dict[int, bytes] = {}
        self.done = False

    def add(self, seq: int, payload: bytes) -> None:
        if seq == self.next_seq:
            self.buffer += payload
            self.next_seq = (seq + len(payload)) & 0xFFFFFFFF
            while self.next_seq in self.pending:
                chunk = self.pending.pop(self.next_seq)
                self.buffer += chunk
                self.next_seq = (self.next_seq + len(chunk)) & 0xFFFFFFFF
        elif ((seq - self.next_seq) & 0xFFFFFFFF) < 0x80000000 and len(self.pending) < 64:
            self.pending.setdefault(seq, payload)


def extract_rows(path: str | Path) -> dict[str, Any]:
    """The rows tshark's four queries returned, read from the file directly.

    `dns`: names; `sni`: names; `http`: [method, host, uri]; `syn`: [dst, port];
    each in packet order, duplicates kept, as tshark printed them. Plus
    `packets`, `unreadable` and `error`.
    """
    rows: dict[str, Any] = {"dns": [], "sni": [], "http": [], "syn": [],
                            "packets": 0, "unreadable": 0, "error": ""}
    flows: dict[tuple, _Flow] = {}
    try:
        with open(path, "rb") as handle:
            for linktype, frame in iter_frames(handle):
                rows["packets"] += 1
                try:
                    network = _network_layer(linktype, frame)
                    if network is None:
                        continue
                    segment = _transport(*network)
                    if segment is None:
                        continue
                    _read_segment(segment, rows, flows)
                except (IndexError, struct.error, ValueError):
                    rows["unreadable"] += 1
    except CaptureError as error:
        rows["error"] = str(error)
    except OSError as error:
        rows["error"] = f"could not read the capture: {error}"
    return rows


def _read_segment(segment: Segment, rows: dict[str, Any], flows: dict[tuple, _Flow]) -> None:
    payload = segment.payload
    if segment.proto == 17:
        if segment.sport in DNS_PORTS or segment.dport in DNS_PORTS:
            name = dns_query_name(payload)
            if name is not None:
                rows["dns"].append(name)
        # tshark counts SSDP as a request only when it goes *to* 1900 from
        # another port (M-SEARCH). A NOTIFY from 1900 to 1900 it reads as the
        # server's side, so not `http.request`: measured 3 Dec on the sweeps'
        # captures, 24 of 24 NOTIFYs in one file. Local-network announcements
        # either way, never the sample's.
        elif (segment.dport == SSDP_PORT and segment.sport != SSDP_PORT
              and _starts_like_http(payload)):
            request = _http_request(payload)
            if request:
                rows["http"].append(list(request))
        return

    # TCP
    syn, ack = bool(segment.flags & 0x02), bool(segment.flags & 0x10)
    if syn and not ack and segment.version == 4:
        rows["syn"].append([segment.dst, str(segment.dport)])
    if not payload:
        return
    if segment.sport == 53 or segment.dport == 53:
        # DNS over TCP: a two-byte length, then the message.
        if len(payload) > 2:
            name = dns_query_name(payload[2:])
            if name is not None:
                rows["dns"].append(name)
        return

    key = (segment.src, segment.sport, segment.dst, segment.dport)
    flow = flows.get(key)
    if flow is None or flow.done:
        if payload[0] == 0x16 and len(payload) > 5 and payload[1] == 3 and payload[5] == 1:
            flow = _Flow("tls", segment.seq, payload)
        elif _starts_like_http(payload):
            flow = _Flow("http", segment.seq, payload)
        else:
            return
        flows[key] = flow
    else:
        flow.add(segment.seq, payload)

    if flow.kind == "tls":
        handshake = _handshake_bytes(bytes(flow.buffer))
        if handshake is None and len(flow.buffer) < _MAX_BUFFER:
            return
        flow.done = True
        if handshake:
            name = client_hello_sni(handshake)
            if name:
                rows["sni"].append(name)
    else:
        end = flow.buffer.find(b"\r\n\r\n")
        if end < 0 and len(flow.buffer) < 8192:
            return
        flow.done = True
        request = _http_request(bytes(flow.buffer[:end + 4] if end >= 0 else flow.buffer))
        if request:
            rows["http"].append(list(request))
