"""Lecture 2, example 1: a SYN flood fills the backlog; SYN cookies keep the server answering.

A server keeps a **backlog** of half-open connections: it has answered a SYN with a SYN-ACK and waits
for the final ACK. Spoofed SYNs never get that ACK, so each entry stays until the server gives up
(about 63 s on Linux: SYN-ACK retries after 1, 2, 4, 8, 16 and 32 s). A few hundred SYNs per second
keep a backlog of 256 entries full, and real clients are turned away.

**SYN cookies** (Bernstein, 1996; RFC 4987 section 3.6) remove the state. The server encodes what it
needs into its initial sequence number and forgets the SYN:

    ISN = 5-bit time counter | 3-bit MSS index | 24-bit MAC(key, 4-tuple, counter)

A real client's ACK acknowledges ISN + 1, so the server recomputes the MAC and rebuilds the connection.
A spoofed SYN costs the server nothing but one SYN-ACK.

Run:  python lectures/02-network-attacks/examples/syn_flood_and_cookies.py
"""

from __future__ import annotations

import hashlib
import hmac
import random
import secrets

from netsec.packets import Packet, syn_flood

BACKLOG = 256
HALF_OPEN_LIFETIME = 63.0  # seconds before the server gives up on a SYN-ACK
# 3 bits: the MSS is rounded down to one of eight values (an illustrative table; Linux uses four for IPv4)
MSS_TABLE = (536, 1220, 1360, 1400, 1440, 1460, 4312, 8960)


def legit_syns(rng: random.Random, start: float, count: int) -> list[Packet]:
    return [
        Packet(start + i * 0.5 + rng.uniform(0, 0.1), f"198.51.100.{i + 1}", "192.0.2.80", 50000 + i, 443, 6, 0, "S")
        for i in range(count)
    ]


def served_with_backlog(packets: list[Packet]) -> set[str]:
    """Clients whose SYN found a free backlog slot. Real clients finish the handshake at once and free it."""
    half_open: list[float] = []  # expiry times of entries held by spoofed SYNs
    served = set()
    for p in sorted(packets, key=lambda q: q.ts):
        half_open = [t for t in half_open if t > p.ts]
        if len(half_open) >= BACKLOG:
            continue  # backlog full: the SYN is dropped
        if p.src.startswith("198.51.100."):
            served.add(p.src)
        else:
            half_open.append(p.ts + HALF_OPEN_LIFETIME)
    return served


class CookieServer:
    """Stateless SYN handling: everything needed later is inside the sequence number."""

    def __init__(self) -> None:
        self.key = secrets.token_bytes(16)

    def _mac(self, p: Packet, counter: int) -> int:
        msg = f"{p.src}|{p.sport}|{p.dst}|{p.dport}|{counter}".encode()
        return int.from_bytes(hmac.new(self.key, msg, hashlib.sha256).digest()[:3], "big")

    def syn_ack_isn(self, syn: Packet, mss: int) -> int:
        counter = int(syn.ts // 64) % 32  # advances every 64 s
        mss_index = max(i for i, m in enumerate(MSS_TABLE) if m <= mss)
        return (counter << 27) | (mss_index << 24) | self._mac(syn, counter)

    def accept_ack(self, ack: Packet, ack_number: int) -> int | None:
        """Returns the client's MSS if the ACK answers a recent SYN-ACK of ours, else None."""
        cookie = (ack_number - 1) % 2**32
        counter, mss_index, mac = cookie >> 27, (cookie >> 24) & 0b111, cookie & 0xFFFFFF
        now = int(ack.ts // 64) % 32
        if (now - counter) % 32 > 1:  # older than about two minutes
            return None
        return (
            MSS_TABLE[mss_index] if hmac.compare_digest(mac.to_bytes(3), self._mac(ack, counter).to_bytes(3)) else None
        )


def main() -> None:
    rng = random.Random(4)
    attack = syn_flood(rng, "192.0.2.80", 443, start=0.0, count=6000, rate=300)  # 300 SYN/s for 20 s
    clients = legit_syns(rng, start=2.0, count=30)

    print("1. Backlog of 256 half-open connections, 300 spoofed SYNs per second")
    served = served_with_backlog(attack + clients)
    full_at = sorted(p.ts for p in attack)[BACKLOG - 1]
    print(f"   the backlog is full after {full_at:.2f} s and stays full while the flood lasts")
    print(f"   real clients served: {len(served)} of {len(clients)}")
    quiet = served_with_backlog(clients)
    print(f"   the same clients without the flood: {len(quiet)} of {len(clients)}")
    assert full_at < 1.5 and len(served) == 0 and len(quiet) == len(clients)

    print("\n2. SYN cookies: no state is kept, every client is served")
    server = CookieServer()
    ok = 0
    for syn in clients:
        isn = server.syn_ack_isn(syn, mss=1460)
        ack = Packet(syn.ts + 0.03, syn.src, syn.dst, syn.sport, syn.dport, 6, 0, "A")
        ok += server.accept_ack(ack, isn + 1) == 1460
    print(f"   real clients served: {ok} of {len(clients)}; state held for the {len(attack)} spoofed SYNs: none")
    assert ok == len(clients)

    print("\n3. What an attacker can and cannot do against cookies")
    target = clients[0]
    blind = Packet(target.ts + 0.03, "203.0.113.9", target.dst, 40000, target.dport, 6, 0, "A")
    guesses = sum(server.accept_ack(blind, rng.getrandbits(32)) is not None for _ in range(20000))
    print(f"   blind ACKs with guessed numbers accepted: {guesses} of 20000 (chance per guess below 2^-24)")
    stale = Packet(target.ts + 200, target.src, target.dst, target.sport, target.dport, 6, 0, "A")
    print(
        f"   a correct cookie replayed 200 s later accepted: {server.accept_ack(stale, server.syn_ack_isn(target, 1460) + 1) is not None}"
    )
    jumbo = clients[-1]
    jumbo_ack = Packet(jumbo.ts + 0.03, jumbo.src, jumbo.dst, jumbo.sport, jumbo.dport, 6, 0, "A")
    rebuilt = server.accept_ack(jumbo_ack, server.syn_ack_isn(jumbo, 9000) + 1)
    print(f"   a client offering MSS 9000 is rebuilt with MSS {rebuilt}")
    assert guesses == 0
    assert server.accept_ack(stale, server.syn_ack_isn(target, 1460) + 1) is None
    assert rebuilt == 8960, "3 bits keep only 8 MSS values"


if __name__ == "__main__":
    main()
