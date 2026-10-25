"""Lecture 5, example 1: a DNS query and answer, byte by byte (RFC 1035, section 4).

We build the query a resolver sends for the A record of example.com, check that it is exactly the
query carried in the repository's sample capture, then build an answer and parse it back, including
the **name compression pointer** that lets the answer refer to the name in the question instead of
repeating it.

Run:  python lectures/05-dns/examples/dns_wire_format.py
"""

from __future__ import annotations

import ipaddress
import struct

QTYPE = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}
CLASS_IN = 1
SAMPLE_QUERY = bytes.fromhex("1a2b01000001000000000000076578616d706c6503636f6d0000010001")  # from netlabs.sample


def encode_name(name: str) -> bytes:
    """'example.com' -> 7 'example' 3 'com' 0: each label prefixed by its length, then a zero byte."""
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.rstrip(".").split(".")) + b"\x00"


def build_query(ident: int, name: str, qtype: str) -> bytes:
    flags = 0x0100  # RD: recursion desired
    header = struct.pack("!HHHHHH", ident, flags, 1, 0, 0, 0)  # 1 question, no answers
    return header + encode_name(name) + struct.pack("!HH", QTYPE[qtype], CLASS_IN)


def build_answer(query: bytes, address: str, ttl: int) -> bytes:
    ident = struct.unpack("!H", query[:2])[0]
    flags = 0x8180  # QR (response), RD copied, RA (recursion available), RCODE 0 (no error)
    header = struct.pack("!HHHHHH", ident, flags, 1, 1, 0, 0)
    question = query[12:]
    pointer = 0xC000 | 12  # the name starts at byte 12 of the message: point back to it
    record = struct.pack("!HHHIH", pointer, QTYPE["A"], CLASS_IN, ttl, 4) + ipaddress.IPv4Address(address).packed
    return header + question + record


def read_name(message: bytes, offset: int) -> tuple[str, int]:
    """Decode a name at ``offset``; returns the name and the offset just after it in the record."""
    labels, end = [], None
    while True:
        length = message[offset]
        if length & 0xC0 == 0xC0:  # compression pointer: continue reading somewhere else
            end = end if end is not None else offset + 2
            offset = struct.unpack("!H", message[offset : offset + 2])[0] & 0x3FFF
            continue
        if length == 0:
            return ".".join(labels), (end if end is not None else offset + 1)
        labels.append(message[offset + 1 : offset + 1 + length].decode("ascii"))
        offset += 1 + length


def parse(message: bytes) -> dict[str, object]:
    ident, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", message[:12])
    qname, offset = read_name(message, 12)
    offset += 4  # skip QTYPE and QCLASS
    answers = []
    for _ in range(an):
        name, offset = read_name(message, offset)
        rtype, _rclass, ttl, rdlength = struct.unpack("!HHIH", message[offset : offset + 10])
        rdata = message[offset + 10 : offset + 10 + rdlength]
        answers.append((name, rtype, ttl, str(ipaddress.IPv4Address(rdata)) if rtype == 1 else rdata.hex()))
        offset += 10 + rdlength
    return {
        "id": ident,
        "response": bool(flags & 0x8000),
        "rcode": flags & 0x000F,
        "question": qname,
        "answers": answers,
    }


def main() -> None:
    query = build_query(0x1A2B, "example.com", "A")
    print(f"Query ({len(query)} bytes): {query.hex(' ')}")
    print("  1a 2b        ID, chosen by the client to match the answer")
    print("  01 00        flags: standard query, recursion desired")
    print("  00 01 ...    1 question, 0 answers, 0 authority, 0 additional")
    print("  07 'example' 03 'com' 00   the name, as length-prefixed labels")
    print("  00 01 00 01  QTYPE A, QCLASS IN")
    print(f"Identical to the DNS query in the repository's sample capture: {query == SAMPLE_QUERY}\n")

    answer = build_answer(query, "93.184.215.14", ttl=3600)
    parsed = parse(answer)
    print(f"Answer ({len(answer)} bytes): {answer.hex(' ')}")
    print(f"  parsed: {parsed}")
    without_compression = len(answer) - 2 + len(encode_name("example.com"))
    print(f"  the answer's name is the 2-byte pointer c0 0c instead of {len(encode_name('example.com'))} bytes")
    print(f"  ({len(answer)} bytes instead of {without_compression}); both fit easily in one UDP datagram")

    # The claims of the lecture, checked:
    assert query == SAMPLE_QUERY, "the hand-built query matches the one captured on the wire"
    assert encode_name("example.com") == b"\x07example\x03com\x00"
    assert parsed["id"] == 0x1A2B and parsed["response"] and parsed["rcode"] == 0
    assert parsed["answers"] == [("example.com", 1, 3600, "93.184.215.14")], (
        "the pointer resolves to the question's name"
    )
    assert len(answer) <= 512, "classic DNS over UDP: messages up to 512 bytes (EDNS(0) allows larger)"


if __name__ == "__main__":
    main()
