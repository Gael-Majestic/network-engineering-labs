"""Lecture 4, example 6: evading a network IDS by insertion (Ptacek & Newsham, 1998).

A network IDS reassembles the TCP stream it sees on the wire and searches it for signatures. The
host reassembles the stream it receives. If the two ever differ, an attacker can show the IDS one
text and the host another.

Here the IDS sensor sits one router hop in front of the web server. The attacker sends the request
"GET /etc/passwd" in segments, plus one extra segment with a decoy byte at an offset that the real
segment will fill later, and with a TTL so low that it expires at the router: the IDS sees it, the
server never does (an *insertion*). Both reassemble overlapping data first-come-first-kept.

The fix is to model the receiver: a sensor that knows the server is one hop further on discards
segments that cannot reach it (Handley, Paxson & Kreibich, 2001, call this normalisation; Snort and
Suricata also apply per-target reassembly policies).

Run:  python lectures/04-intrusion-detection/examples/insertion_evasion.py
"""

from __future__ import annotations

from typing import NamedTuple

SIGNATURE = b"/etc/passwd"
HOPS_SENSOR_TO_SERVER = 1  # one router between the sensor and the server


class Segment(NamedTuple):
    offset: int  # byte offset in the stream (sequence number - initial sequence number - 1)
    data: bytes
    ttl: int  # TTL as the packet passes the sensor


def reassemble(segments: list[Segment]) -> bytes:
    """First-come-first-kept: a byte already received is not overwritten by a later copy."""
    stream: dict[int, int] = {}
    for seg in segments:
        for i, byte in enumerate(seg.data):
            stream.setdefault(seg.offset + i, byte)
    return bytes(stream[i] for i in sorted(stream))


def reaches_server(seg: Segment) -> bool:
    return seg.ttl > HOPS_SENSOR_TO_SERVER  # every router decrements the TTL and drops it at zero


def main() -> None:
    attack = [
        Segment(0, b"GET /etc/pa", ttl=60),
        Segment(11, b"X", ttl=1),  # the decoy: dies at the router
        Segment(11, b"sswd HTTP/1.1\r\n\r\n", ttl=60),
    ]
    naive = reassemble(attack)
    server = reassemble([s for s in attack if reaches_server(s)])
    normalising = reassemble([s for s in attack if reaches_server(s)])

    print("Segments as they pass the sensor:")
    for s in attack:
        print(f"   offset {s.offset:>2}  ttl {s.ttl:>2}  {s.data!r}")
    print(f"\nnaive sensor reassembles      {naive!r:<40} alert: {SIGNATURE in naive}")
    print(f"the server receives           {server!r:<40} attack delivered: {SIGNATURE in server}")
    print(f"TTL-aware sensor reassembles  {normalising!r:<40} alert: {SIGNATURE in normalising}")

    assert SIGNATURE not in naive and SIGNATURE in server, "insertion: the IDS and the server read different text"
    assert normalising == server, "modelling the path makes the sensor see what the server sees"


if __name__ == "__main__":
    main()
