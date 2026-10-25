"""Read and write classic libpcap capture files without third-party packages.

File format: https://www.tcpdump.org/manpages/pcap-savefile.5.html
Link types:  https://www.tcpdump.org/linktypes.html

Supported: Ethernet (with 802.1Q VLAN tags) and raw IP link types; IPv4 and IPv6; TCP and UDP.
Other packets are skipped, and the reader counts them so nothing disappears silently.
"""

from __future__ import annotations

import struct
from collections.abc import Iterable, Iterator
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from .subnet import int_to_ip

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_VLAN = (0x8100, 0x88A8)

PROTO_TCP = 6
PROTO_UDP = 17

# TCP flag bits (RFC 9293, section 3.1)
FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = (1 << i for i in range(8))
FLAG_NAMES = {FIN: "FIN", SYN: "SYN", RST: "RST", PSH: "PSH", ACK: "ACK", URG: "URG", ECE: "ECE", CWR: "CWR"}

MAGIC_MICRO = 0xA1B2C3D4
MAGIC_NANO = 0xA1B23C4D


@dataclass(frozen=True)
class Packet:
    """The fields of one TCP or UDP packet that flow analysis needs."""

    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    proto: int
    ip_len: int  # bytes on the wire from the IP header onwards
    payload_len: int  # transport payload bytes
    tcp_flags: int = 0
    window: int = 0

    def flag_names(self) -> str:
        return ",".join(name for bit, name in FLAG_NAMES.items() if self.tcp_flags & bit) or "-"


@dataclass
class ReadStats:
    frames: int = 0
    parsed: int = 0
    skipped: dict[str, int] = field(default_factory=dict)

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1


# --------------------------------------------------------------------------- reading


def _parse_ip(data: bytes, ts: float, stats: ReadStats) -> Packet | None:
    if not data:
        stats.skip("empty frame")
        return None
    version = data[0] >> 4
    if version == 4:
        if len(data) < 20:
            stats.skip("truncated IPv4 header")
            return None
        ihl = (data[0] & 0x0F) * 4
        total_len, _, frag = struct.unpack_from("!HHH", data, 2)
        proto = data[9]
        src, dst = struct.unpack_from("!II", data, 12)
        src_text, dst_text = int_to_ip(src), int_to_ip(dst)
        if frag & 0x1FFF:
            # A non-first fragment carries no transport header (RFC 791).
            stats.skip("non-first IPv4 fragment")
            return None
        transport = data[ihl:total_len]
        ip_len = total_len
    elif version == 6:
        if len(data) < 40:
            stats.skip("truncated IPv6 header")
            return None
        payload_len, proto = struct.unpack_from("!HB", data, 4)
        src_text = _ipv6_text(data[8:24])
        dst_text = _ipv6_text(data[24:40])
        transport = data[40 : 40 + payload_len]
        ip_len = 40 + payload_len
    else:
        stats.skip(f"IP version {version}")
        return None

    if proto == PROTO_TCP and len(transport) >= 20:
        sport, dport = struct.unpack_from("!HH", transport, 0)
        offset = (transport[12] >> 4) * 4
        flags = transport[13]
        (window,) = struct.unpack_from("!H", transport, 14)
        return Packet(ts, src_text, dst_text, sport, dport, proto, ip_len, len(transport) - offset, flags, window)
    if proto == PROTO_UDP and len(transport) >= 8:
        sport, dport, udp_len = struct.unpack_from("!HHH", transport, 0)
        return Packet(ts, src_text, dst_text, sport, dport, proto, ip_len, udp_len - 8)
    stats.skip(f"IP protocol {proto}")
    return None


def _ipv6_text(raw: bytes) -> str:
    groups = struct.unpack("!8H", raw)
    return ":".join(f"{g:x}" for g in groups)


def _parse_frame(linktype: int, frame: bytes, ts: float, stats: ReadStats) -> Packet | None:
    if linktype == LINKTYPE_RAW:
        return _parse_ip(frame, ts, stats)
    if linktype != LINKTYPE_ETHERNET:
        stats.skip(f"link type {linktype}")
        return None
    if len(frame) < 14:
        stats.skip("truncated Ethernet header")
        return None
    offset = 12
    (ethertype,) = struct.unpack_from("!H", frame, offset)
    while ethertype in ETHERTYPE_VLAN:  # 802.1Q / 802.1ad tags add four bytes each
        offset += 4
        (ethertype,) = struct.unpack_from("!H", frame, offset)
    if ethertype not in (ETHERTYPE_IPV4, ETHERTYPE_IPV6):
        stats.skip(f"ethertype 0x{ethertype:04x}")
        return None
    return _parse_ip(frame[offset + 2 :], ts, stats)


def read_pcap(source: str | Path | BinaryIO, stats: ReadStats | None = None) -> Iterator[Packet]:
    """Yield the TCP and UDP packets of a classic pcap file, in file order."""
    stats = stats if stats is not None else ReadStats()
    with ExitStack() as stack:
        handle = stack.enter_context(open(source, "rb")) if isinstance(source, (str, Path)) else source
        header = handle.read(24)
        if len(header) < 24:
            raise ValueError("file too short for a pcap global header")
        magic_le = struct.unpack("<I", header[:4])[0]
        if magic_le in (MAGIC_MICRO, MAGIC_NANO):
            endian = "<"
        elif struct.unpack(">I", header[:4])[0] in (MAGIC_MICRO, MAGIC_NANO):
            endian = ">"
        else:
            raise ValueError("not a classic pcap file (pcapng is not supported)")
        magic = struct.unpack(endian + "I", header[:4])[0]
        divisor = 1e9 if magic == MAGIC_NANO else 1e6
        linktype = struct.unpack(endian + "I", header[20:24])[0] & 0x0FFFFFFF
        record = struct.Struct(endian + "IIII")
        while True:
            rec = handle.read(16)
            if len(rec) < 16:
                return
            sec, frac, incl_len, _orig_len = record.unpack(rec)
            frame = handle.read(incl_len)
            stats.frames += 1
            packet = _parse_frame(linktype, frame, sec + frac / divisor, stats)
            if packet is not None:
                stats.parsed += 1
                yield packet


# --------------------------------------------------------------------------- writing


def ipv4_checksum(header: bytes) -> int:
    """The Internet checksum (RFC 1071): one's-complement sum of 16-bit words."""
    if len(header) % 2:
        header += b"\x00"
    total: int = sum(struct.unpack(f"!{len(header) // 2}H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def build_frame(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    proto: int = PROTO_TCP,
    payload: bytes = b"",
    flags: int = ACK,
    window: int = 64240,
    ident: int = 0,
) -> bytes:
    """Build an Ethernet + IPv4 + TCP/UDP frame. Used to create test captures."""
    from .subnet import ip_to_int

    if proto == PROTO_TCP:
        transport = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, window, 0, 0) + payload
    elif proto == PROTO_UDP:
        transport = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    else:
        raise ValueError("only TCP and UDP frames are supported")
    total_len = 20 + len(transport)
    ip = struct.pack("!BBHHHBBHII", 0x45, 0, total_len, ident, 0x4000, 64, proto, 0, ip_to_int(src), ip_to_int(dst))
    ip = ip[:10] + struct.pack("!H", ipv4_checksum(ip)) + ip[12:]
    ethernet = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + struct.pack("!H", ETHERTYPE_IPV4)
    return ethernet + ip + transport


def write_pcap(path: str | Path, frames: Iterable[tuple[float, bytes]], linktype: int = LINKTYPE_ETHERNET) -> int:
    """Write ``(timestamp, frame)`` pairs as a microsecond pcap file. Returns the frame count."""
    count = 0
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHiIII", MAGIC_MICRO, 2, 4, 0, 0, 65535, linktype))
        for ts, frame in frames:
            sec = int(ts)
            usec = int(round((ts - sec) * 1e6))
            if usec == 1_000_000:
                sec, usec = sec + 1, 0
            out.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            out.write(frame)
            count += 1
    return count
