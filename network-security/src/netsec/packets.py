"""A minimal packet model, and generators for the traffic the lectures discuss.

Real captures are read with Wireshark, Zeek or a library such as dpkt. Here a packet holds only the
header fields an intrusion detection system looks at, so the examples need no capture files. The
generators produce the four traffic classes of the CIC-DDoS2019 study used throughout the course:
benign sessions, SYN floods, UDP floods and DNS reflection.

Addresses come from the documentation ranges of RFC 5737 (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) and the private range 10.0.0.0/8.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

TCP = 6
UDP = 17
MSS = 1460  # TCP payload per segment on an Ethernet path (1500 - 20 IP - 20 TCP)
MAX_UDP_PAYLOAD = 1472  # largest UDP payload in one unfragmented IPv4 packet on Ethernet (1500 - 20 - 8)
COMMON_WINDOWS = (8192, 29200, 64240, 65535)  # initial TCP windows of common operating systems


@dataclass(frozen=True)
class Packet:
    """The fields of one IP packet that the course uses."""

    ts: float  # capture time, seconds
    src: str
    dst: str
    sport: int
    dport: int
    proto: int  # TCP (6) or UDP (17)
    payload: int = 0  # transport payload bytes
    flags: str = ""  # TCP flags as letters: S(YN), A(CK), F(IN), R(ST), P(SH)
    win: int = 0  # TCP window field
    ip_id: int = 0  # IP identification field
    data: bytes = b""  # payload content, only where a lecture inspects it

    def has(self, flag: str) -> bool:
        return flag in self.flags


def tcp_session(
    rng: random.Random,
    client: str,
    server: str,
    dport: int,
    start: float,
    request: int,
    response: int,
    rtt: float = 0.02,
    data: bytes = b"",
) -> list[Packet]:
    """A complete TCP connection: handshake, one request and response, and a FIN close from both sides."""
    sport = rng.randint(49152, 65535)
    cwin, swin = rng.choice(COMMON_WINDOWS), rng.choice(COMMON_WINDOWS)
    t = start

    def c2s(dt: float, flags: str, payload: int = 0, body: bytes = b"") -> Packet:
        nonlocal t
        t += dt
        return Packet(t, client, server, sport, dport, TCP, payload, flags, cwin, rng.getrandbits(16), body)

    def s2c(dt: float, flags: str, payload: int = 0) -> Packet:
        nonlocal t
        t += dt
        return Packet(t, server, client, dport, sport, TCP, payload, flags, swin, rng.getrandbits(16))

    packets = [c2s(0.0, "S"), s2c(rtt / 2, "SA"), c2s(rtt / 2, "A")]
    packets += [c2s(0.0005, "PA", size, data) for size in _segments(request)]
    packets += [s2c(rtt / 2 + 0.002, "PA", size) for size in _segments(response)]
    packets += [c2s(rtt / 2, "A"), c2s(0.05, "FA"), s2c(rtt / 2, "FA"), c2s(rtt / 2, "A")]
    return packets


def dns_lookup(rng: random.Random, client: str, resolver: str, start: float) -> list[Packet]:
    """A DNS query over UDP and its answer: one small packet each way."""
    sport = rng.randint(49152, 65535)
    query = rng.randint(28, 60)
    answer = query + rng.randint(16, 200)
    return [
        Packet(start, client, resolver, sport, 53, UDP, query, ip_id=rng.getrandbits(16)),
        Packet(start + rng.uniform(0.002, 0.04), resolver, client, 53, sport, UDP, answer, ip_id=rng.getrandbits(16)),
    ]


def syn_flood(rng: random.Random, target: str, dport: int, start: float, count: int, rate: float) -> list[Packet]:
    """SYNs from spoofed sources at `rate` packets per second. Nobody completes a handshake."""
    packets = []
    t = start
    for _ in range(count):
        t += rng.expovariate(rate)
        src = f"203.0.113.{rng.randint(1, 254)}"
        packets.append(Packet(t, src, target, rng.randint(1024, 65535), dport, TCP, 0, "S", rng.choice(COMMON_WINDOWS)))
    return packets


def udp_flood(
    rng: random.Random, attacker: str, target: str, start: float, flows: int, per_flow: int, size: int
) -> list[Packet]:
    """`flows` streams of `per_flow` equal-sized UDP datagrams, each stream to a random port."""
    packets = []
    for i in range(flows):
        sport, dport = rng.randint(1024, 65535), rng.randint(1, 65535)
        t = start + i * 0.001
        for _ in range(per_flow):
            t += rng.uniform(0.0001, 0.0005)
            packets.append(Packet(t, attacker, target, sport, dport, UDP, size, ip_id=rng.getrandbits(16)))
    return packets


def dns_reflection(
    rng: random.Random, reflectors: list[str], victim: str, start: float, answers: int, answer_bytes: int = 2944
) -> list[Packet]:
    """Large DNS answers from open resolvers to a victim that never asked.

    An answer larger than one Ethernet frame is fragmented by IP: 2,944 payload bytes arrive as two
    packets of 1,472 bytes that share an IP identification, the pattern of DrDoS_DNS in CIC-DDoS2019.
    """
    packets = []
    t = start
    vport = rng.randint(1024, 65535)  # the port the spoofed queries named as their source
    for _ in range(answers):
        t += rng.uniform(0.0002, 0.002)
        reflector = rng.choice(reflectors)
        ident = rng.getrandbits(16)
        for size in _fragments(answer_bytes):
            packets.append(Packet(t, reflector, victim, 53, vport, UDP, size, ip_id=ident))
    return packets


def _segments(total: int) -> list[int]:
    return [min(MSS, total - offset) for offset in range(0, total, MSS)] or [0]


def _fragments(total: int) -> list[int]:
    return [min(MAX_UDP_PAYLOAD, total - offset) for offset in range(0, total, MAX_UDP_PAYLOAD)]
