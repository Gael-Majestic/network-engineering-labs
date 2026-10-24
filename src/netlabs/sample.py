"""A small synthetic capture with the cases that trip up flow meters.

It is generated, not recorded, so it contains no one's real traffic and can be committed freely.
"""

from __future__ import annotations

from pathlib import Path

from .pcap import ACK, FIN, PROTO_UDP, PSH, RST, SYN, build_frame, write_pcap

CLIENT, SERVER, RESOLVER = "10.0.0.10", "192.0.2.80", "198.51.100.53"  # RFC 5737 documentation ranges


def sample_frames() -> list[tuple[float, bytes]]:
    frames: list[tuple[float, bytes]] = []

    def tcp(t: float, forward: bool, flags: int, payload: bytes = b"", sport: int = 50000, window: int = 64240) -> None:
        if forward:
            frames.append((t, build_frame(CLIENT, SERVER, sport, 80, flags=flags, payload=payload, window=window)))
        else:
            frames.append((t, build_frame(SERVER, CLIENT, 80, sport, flags=flags, payload=payload, window=window)))

    # 1. A complete HTTP-like connection: handshake, request, response, FIN from both sides, last ACK.
    tcp(1.000, True, SYN, window=64240)
    tcp(1.010, False, SYN | ACK, window=65160)
    tcp(1.011, True, ACK)
    tcp(1.012, True, PSH | ACK, b"GET / HTTP/1.1\r\nHost: example\r\n\r\n")
    tcp(1.030, False, PSH | ACK, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    tcp(1.031, True, FIN | ACK)
    tcp(1.040, False, FIN | ACK)
    tcp(1.041, True, ACK)  # the final ACK: still part of the same connection

    # 2. The same port pair is reused: a new SYN opens a new flow.
    tcp(5.000, True, SYN, sport=50000)
    tcp(5.010, False, RST | ACK, sport=50000)  # port closed now: the server resets

    # 3. A lone SYN that never gets an answer: a one-packet flow, kept.
    tcp(6.000, True, SYN, sport=50001)

    # 4. A DNS query and its answer over UDP.
    query = bytes.fromhex("1a2b01000001000000000000076578616d706c6503636f6d0000010001")
    frames.append((7.000, build_frame(CLIENT, RESOLVER, 53000, 53, proto=PROTO_UDP, payload=query)))
    frames.append((7.020, build_frame(RESOLVER, CLIENT, 53, 53000, proto=PROTO_UDP, payload=query + b"\x00" * 16)))
    return frames


def write_sample_capture(path: Path) -> int:
    return write_pcap(path, sample_frames())
