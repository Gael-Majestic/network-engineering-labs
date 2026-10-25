"""Lecture 7, example 2: a DHCP message on the wire (RFC 2131 and RFC 2132).

We build the DHCPDISCOVER a laptop broadcasts and the DHCPOFFER a server answers with, byte by byte,
then parse them back. DHCP messages are UDP datagrams from port 68 (client) to port 67 (server), with
a fixed 236-byte header, a 4-byte "magic cookie", and a list of options. Finally the DISCOVER is
wrapped in UDP, IPv4 and Ethernet and read back with this repository's pcap reader.

Run:  python lectures/07-dhcp/examples/dhcp_packet.py
"""

from __future__ import annotations

import ipaddress
import struct
import tempfile
from pathlib import Path

from netlabs.pcap import PROTO_UDP, build_frame, read_pcap, write_pcap

MAGIC_COOKIE = 0x63825363
MESSAGE_TYPES = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 5: "ACK", 6: "NAK", 7: "RELEASE"}
OPTION_NAMES = {1: "subnet mask", 3: "router", 6: "DNS server", 51: "lease time", 53: "message type",
                54: "server identifier", 55: "parameter request list", 255: "end"}  # fmt: skip
HEADER = struct.Struct("!BBBBIHH4s4s4s4s16s64s128s")  # 236 bytes, RFC 2131 section 2


def ip(text: str) -> bytes:
    return ipaddress.IPv4Address(text).packed


def build(
    op: int, xid: int, mac: str, options: list[tuple[int, bytes]], yiaddr: str = "0.0.0.0", broadcast: bool = True
) -> bytes:
    chaddr = bytes.fromhex(mac.replace(":", "")).ljust(16, b"\0")
    flags = 0x8000 if broadcast else 0  # "please broadcast your reply: I have no address yet"
    header = HEADER.pack(op, 1, 6, 0, xid, 0, flags, ip("0.0.0.0"), ip(yiaddr), ip("0.0.0.0"), ip("0.0.0.0"),
                         chaddr, b"", b"")  # fmt: skip
    body = b"".join(bytes([code, len(value)]) + value for code, value in options)
    return header + struct.pack("!I", MAGIC_COOKIE) + body + b"\xff"  # option 255 ends the list


def parse(message: bytes) -> dict[str, object]:
    op, _htype, _hlen, _hops, xid, _secs, flags, _ci, yi, _si, _gi, chaddr, _sname, _file = HEADER.unpack(message[:236])
    assert struct.unpack("!I", message[236:240])[0] == MAGIC_COOKIE
    options: dict[int, bytes] = {}
    i = 240
    while message[i] != 255:
        code, length = message[i], message[i + 1]
        options[code] = message[i + 2 : i + 2 + length]
        i += 2 + length
    return {
        "op": "BOOTREQUEST" if op == 1 else "BOOTREPLY",
        "xid": f"0x{xid:08x}",
        "broadcast flag": bool(flags & 0x8000),
        "client MAC": ":".join(f"{b:02x}" for b in chaddr[:6]),
        "your address (yiaddr)": str(ipaddress.IPv4Address(yi)),
        "message type": MESSAGE_TYPES[options[53][0]],
        "options": {OPTION_NAMES.get(code, code): value for code, value in options.items()},
    }


def describe(name: str, message: bytes) -> dict[str, object]:
    parsed = parse(message)
    print(f"{name}: {len(message)} bytes")
    for key, value in parsed.items():
        if key == "options":
            for option, raw in value.items():  # type: ignore[union-attr]
                shown = raw.hex(" ") if isinstance(raw, bytes) else raw
                print(f"    option {option:<24} {shown}")
        else:
            print(f"  {key:<24} {value}")
    return parsed


def main() -> None:
    mac, xid = "02:00:00:00:00:01", 0x3903F326
    discover = build(1, xid, mac, [(53, b"\x01"), (55, bytes([1, 3, 6, 51]))])
    offer = build(
        2, xid, mac,
        [(53, b"\x02"), (54, ip("192.168.10.1")), (51, struct.pack("!I", 3600)), (1, ip("255.255.255.0")),
         (3, ip("192.168.10.1")), (6, ip("192.168.10.1"))],
        yiaddr="192.168.10.100",
    )  # fmt: skip

    d = describe("DHCPDISCOVER (client -> 255.255.255.255:67)", discover)
    print()
    o = describe("DHCPOFFER (server -> client:68)", offer)
    lease = struct.unpack("!I", o["options"]["lease time"])[0]  # type: ignore[index]
    print(
        f"\nThe OFFER proposes {o['your address (yiaddr)']} for {lease} s; the same xid {o['xid']} ties it to the DISCOVER."
    )

    frame = build_frame("0.0.0.0", "255.255.255.255", 68, 67, proto=PROTO_UDP, payload=discover)
    with tempfile.TemporaryDirectory() as tmp:
        capture = Path(tmp) / "dhcp.pcap"
        write_pcap(capture, [(0.0, frame)])
        packet = next(read_pcap(capture))
    print(
        f"\nOn the wire: {len(frame)} bytes; the pcap reader sees UDP {packet.src}:{packet.sport} -> {packet.dst}:{packet.dport}"
    )

    # The claims of the lecture, checked:
    assert len(discover) == 236 + 4 + 3 + 6 + 1, "fixed header + cookie + two options + end"
    assert d["message type"] == "DISCOVER" and d["broadcast flag"] and d["your address (yiaddr)"] == "0.0.0.0"
    assert o["message type"] == "OFFER" and o["your address (yiaddr)"] == "192.168.10.100" and lease == 3600
    assert (packet.src, packet.dst, packet.sport, packet.dport) == ("0.0.0.0", "255.255.255.255", 68, 67)


if __name__ == "__main__":
    main()
