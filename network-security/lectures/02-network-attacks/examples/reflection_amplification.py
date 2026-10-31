"""Lecture 2, example 2: DNS reflection and amplification, seen by the attacker, the victim and the ISP.

The attacker sends small DNS queries to open resolvers with the victim's address as the source. The
resolvers answer the victim with large responses. Two things make this attractive:

* **reflection**: the victim sees traffic from thousands of legitimate DNS servers, not the attacker;
* **amplification**: each query byte becomes many answer bytes. Rossow (2014) defines the bandwidth
  amplification factor as answer payload / query payload (UDP payloads, both directions).

The answer here is 2,944 bytes, which IP fragments into two packets of 1,472 payload bytes.
Ingress filtering at the attacker's ISP (BCP 38, RFC 2827) drops packets whose source address does not
belong to the customer who sent them, and the attack never starts.

Run:  python lectures/02-network-attacks/examples/reflection_amplification.py
"""

from __future__ import annotations

import ipaddress
import random

from netsec.flows import extract_flows, features
from netsec.packets import UDP, Packet, dns_lookup, dns_reflection

VICTIM = "192.0.2.10"
ATTACKER_PREFIX = ipaddress.ip_network("198.51.100.0/24")  # the attacker's own customer network
QUERY_BYTES = 64  # an ANY query with an EDNS0 option asking for large answers
ANSWER_BYTES = 2944


def ingress_filter(packets: list[Packet], customer: ipaddress.IPv4Network) -> list[Packet]:
    """BCP 38 at the ISP edge: forward only packets whose source belongs to the customer."""
    return [p for p in packets if ipaddress.ip_address(p.src) in customer]


def main() -> None:
    rng = random.Random(5)
    reflectors = [f"203.0.113.{i}" for i in range(1, 51)]
    vport = 40000
    queries = [
        Packet(i * 0.001, VICTIM, rng.choice(reflectors), vport, 53, UDP, QUERY_BYTES) for i in range(2000)
    ]  # the source is forged: the attacker writes the victim's address
    answers = dns_reflection(rng, reflectors, VICTIM, start=0.0, answers=len(queries), answer_bytes=ANSWER_BYTES)

    sent = sum(p.payload for p in queries)
    received = sum(p.payload for p in answers)
    baf = received / sent
    print("1. Amplification")
    print(f"   attacker sends   {len(queries):>5} queries, {sent:>9,} bytes")
    print(f"   victim receives  {len(answers):>5} packets, {received:>9,} bytes")
    print(
        f"   bandwidth amplification factor {baf:.0f}: a 10 Mbit/s uplink becomes {10 * baf:.0f} Mbit/s at the victim"
    )
    assert len(answers) == 2 * len(queries), "every 2,944-byte answer arrives as two fragments"
    assert 28 <= baf <= 54, "within the range CISA reports for DNS (28 to 54)"

    print("\n2. The victim's view, as flows")
    flows = extract_flows(answers)
    shapes = {
        (f["Protocol"], f["Fwd Packet Length Mean"], f["Fwd Packet Length Std"], f["Total Backward Packets"])
        for f in map(features, flows)
    }
    sources = {fl.forward for fl in flows}
    print(f"   {len(flows)} flows, from {len(sources)} different DNS servers, all from source port 53")
    print("   every flow: UDP, forward packet size 1472 with no spread, no packet in the other direction")
    lookup = features(extract_flows(dns_lookup(rng, "192.0.2.10", "203.0.113.1", 0.0))[0])
    print(
        f"   an ordinary lookup for comparison: {lookup['Total Fwd Packets']} query of {lookup['Fwd Packet Length Mean']:.0f} bytes, {lookup['Total Backward Packets']} answer"
    )
    assert shapes == {(UDP, 1472.0, 0.0, 0)}
    assert len(sources) == len(reflectors) and {port for _, port in sources} == {53}
    assert (lookup["Total Fwd Packets"], lookup["Total Backward Packets"]) == (1, 1)

    print("\n3. Ingress filtering (BCP 38) at the attacker's ISP")
    honest = Packet(0.0, "198.51.100.7", "203.0.113.1", 41000, 53, UDP, 40)
    passed = ingress_filter([*queries, honest], ATTACKER_PREFIX)
    print(
        f"   forged queries forwarded: {sum(p is not honest for p in passed)} of {len(queries)}; the customer's real lookup: forwarded"
    )
    assert passed == [honest]


if __name__ == "__main__":
    main()
