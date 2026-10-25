"""Lecture 1, example 1: encapsulation, one header per layer.

We build the frame a laptop sends when it asks a web server for a page (an HTTP request in a TCP
segment in an IPv4 packet in an Ethernet frame), then take it apart again, layer by layer, exactly
as each device on the path would read it. Finally we flip one bit and show that the IPv4 header
checksum catches it.

Run:  python lectures/01-how-data-moves/examples/encapsulation.py
"""

from __future__ import annotations

import struct

from netlabs.pcap import ACK, PSH, build_frame, ipv4_checksum

REQUEST = b"GET /index.html HTTP/1.1\r\nHost: www.example.com\r\n\r\n"


def mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def ip(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


def main() -> None:
    frame = build_frame("192.168.1.10", "93.184.215.14", 51514, 80, payload=REQUEST, flags=PSH | ACK)
    print(f"The whole frame is {len(frame)} bytes:\n  {frame[:40].hex(' ')} ...\n")

    # Layer 2: Ethernet II header, 14 bytes (IEEE 802.3): destination MAC, source MAC, EtherType.
    dst_mac, src_mac, ethertype = struct.unpack("!6s6sH", frame[:14])
    print("Layer 2  Ethernet (14 bytes)")
    print(f"  destination MAC {mac(dst_mac)}, source MAC {mac(src_mac)}, EtherType 0x{ethertype:04x} (IPv4)")

    # Layer 3: IPv4 header, 20 bytes without options (RFC 791).
    ip_header = frame[14:34]
    ver_ihl, _tos, total_len, _ident, flags_frag, ttl, proto, checksum, src, dst = struct.unpack(
        "!BBHHHBBH4s4s", ip_header
    )
    dont_fragment = bool(flags_frag & 0x4000)
    print("Layer 3  IPv4 (20 bytes)")
    print(f"  version {ver_ihl >> 4}, header {4 * (ver_ihl & 0x0F)} bytes, total length {total_len}, TTL {ttl}")
    print(f"  protocol {proto} (TCP), don't fragment={dont_fragment}, {ip(src)} -> {ip(dst)}")
    print(f"  checksum 0x{checksum:04x}; recomputed over the header it gives {ipv4_checksum(ip_header):#06x} (valid)")

    # Layer 4: TCP header, 20 bytes without options (RFC 9293).
    tcp_header = frame[34:54]
    sport, dport, _seq, _ack, offset, flags, window = struct.unpack("!HHIIBBH", tcp_header[:16])
    print("Layer 4  TCP (20 bytes)")
    print(f"  ports {sport} -> {dport} (HTTP), header {4 * (offset >> 4)} bytes, flags PSH+ACK={flags == PSH | ACK}")
    print(f"  receive window {window} bytes")

    # Layer 7: what is left is the application's data.
    payload = frame[54:]
    print(f"Layer 7  HTTP ({len(payload)} bytes)\n  {payload.decode().splitlines()[0]}")

    overhead = 14 + 20 + 20
    print(
        f"\nHeaders: {overhead} bytes for {len(payload)} bytes of data ({len(payload) / len(frame):.0%} of the frame)."
    )
    full = 1460 / (1460 + overhead + 4 + 8 + 12)  # + Ethernet FCS, preamble, inter-frame gap
    print(f"A full 1500-byte packet carries 1460 bytes of TCP data: {full:.1%} of the bits on the wire.")

    # A transmission error: flip one bit of the TTL. The receiver's checksum test now fails.
    damaged = bytearray(ip_header)
    damaged[8] ^= 0x01
    print(
        f"\nFlip one bit in the IPv4 header: checksum test gives {ipv4_checksum(bytes(damaged)):#06x} (not 0): dropped."
    )

    # The claims of the lecture, checked:
    assert ethertype == 0x0800 and ver_ihl >> 4 == 4 and proto == 6, "each header names the next one"
    assert (sport, dport) == (51514, 80) and payload == REQUEST, (
        "the payload arrives untouched under 54 bytes of headers"
    )
    assert total_len == len(frame) - 14, "IPv4 total length = IP header + TCP header + data"
    assert ipv4_checksum(ip_header) == 0, "a correct header sums to zero"
    assert ipv4_checksum(bytes(damaged)) != 0, "a single flipped bit is detected"


if __name__ == "__main__":
    main()
