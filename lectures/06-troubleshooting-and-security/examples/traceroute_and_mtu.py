"""Lecture 6, example 1: traceroute and path MTU discovery, two tools built on ICMP.

1. Traceroute. The laptop sends probes with TTL = 1, 2, 3, ... Each router decrements the TTL; the
   router where it reaches zero drops the probe and returns ICMP "time exceeded" (type 11) from its
   own address, which reveals the hop. The destination answers the last probe with ICMP "port
   unreachable" (type 3, code 3). One router is configured not to send ICMP, so it shows as * * *,
   yet traffic passes through it normally.
2. Path MTU discovery (RFC 1191). One link on the path is a tunnel with an MTU of 1400 bytes. A
   1500-byte packet with "don't fragment" set cannot cross it, so that router drops it and returns
   ICMP "fragmentation needed" (type 3, code 4) with the next-hop MTU. The sender lowers its packet
   size and the data gets through. If a firewall drops all ICMP, the sender never learns: small
   packets (the TCP handshake) work, full-size ones vanish. That is a **PMTUD black hole**.

Run:  python lectures/06-troubleshooting-and-security/examples/traceroute_and_mtu.py
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Hop:
    name: str
    address: str
    delay_ms: float  # one-way delay from the previous hop
    answers_icmp: bool = True
    next_mtu: int = 1500  # MTU of the link leaving this hop


PATH = [
    Hop("home router", "192.168.1.1", 1.0),
    Hop("ISP edge", "196.21.45.1", 6.0),
    Hop("ISP core (ICMP rate-limited)", "196.21.0.9", 3.0, answers_icmp=False),
    Hop("tunnel endpoint", "41.0.12.5", 8.0, next_mtu=1400),
    Hop("transit", "102.65.4.17", 4.0),
]
DESTINATION = Hop("web server", "93.184.215.14", 2.0)


def send_probe(ttl: int) -> tuple[str | None, int | None, float]:
    """Return (who answered, ICMP type, round-trip time) for one probe."""
    elapsed = 0.0
    for hop in PATH:
        elapsed += hop.delay_ms
        ttl -= 1
        if ttl == 0:
            return (hop.address, 11, 2 * elapsed) if hop.answers_icmp else (None, None, 0.0)
    elapsed += DESTINATION.delay_ms
    return DESTINATION.address, 3, 2 * elapsed


def traceroute(max_hops: int = 10) -> list[str | None]:
    found: list[str | None] = []
    for ttl in range(1, max_hops + 1):
        address, icmp_type, rtt = send_probe(ttl)
        times = f"{rtt:5.1f} ms" if address else "*"
        line = f"  {ttl:>2}  {address or '* * *':<16} {times:>9}   {'(destination)' if icmp_type == 3 else ''}"
        print(line.rstrip())
        found.append(address)
        if icmp_type == 3:
            break
    return found


def deliver(size: int, icmp_allowed: bool) -> tuple[bool, int | None]:
    """Send one packet with DF set. Returns (delivered, MTU reported back by ICMP, if any)."""
    for hop in PATH:
        if size > hop.next_mtu:
            return False, hop.next_mtu if icmp_allowed else None  # dropped; ICMP type 3 code 4 (or nothing)
    return True, None


def transfer(icmp_allowed: bool) -> tuple[bool, int, list[str]]:
    log, size = [], 1500
    for _attempt in range(3):
        delivered, mtu = deliver(size, icmp_allowed)
        if delivered:
            log.append(f"{size}-byte packet delivered")
            return True, size, log
        if mtu is None:
            log.append(f"{size}-byte packet lost, no ICMP received: retransmit the same size")
        else:
            log.append(f"{size}-byte packet dropped; ICMP 'fragmentation needed, next-hop MTU {mtu}'")
            size = mtu
    return False, size, log


def main() -> None:
    print(f"1. traceroute {DESTINATION.address}")
    hops = traceroute()

    print("\n2. Path MTU discovery: the handshake (60-byte packets) works in both cases")
    assert deliver(60, icmp_allowed=False)[0]
    ok, size, log = transfer(icmp_allowed=True)
    print("   ICMP allowed:   " + " -> ".join(log))
    blackholed, _, blocked_log = transfer(icmp_allowed=False)
    print("   ICMP blocked:   " + " -> ".join(blocked_log[:2]) + " -> ... (the connection hangs)")

    # The claims of the lecture, checked:
    assert hops[2] is None, "a router that sends no ICMP shows as * * * but still forwards traffic"
    assert hops[-1] == DESTINATION.address and len(hops) == len(PATH) + 1, "one line per hop"
    assert ok and size == 1400, "ICMP 'fragmentation needed' teaches the sender the path MTU"
    assert not blackholed, "filtering all ICMP creates a black hole for full-size packets"


if __name__ == "__main__":
    main()
