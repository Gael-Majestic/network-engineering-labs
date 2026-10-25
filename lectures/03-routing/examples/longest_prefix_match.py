"""Lecture 3, example 1: how a router picks a route, longest prefix match.

A router's forwarding table often has several routes that match the same destination. The rule
(RFC 1812, section 5.2.4.3) is: **the most specific route wins**, the one with the longest prefix.
The order of the entries in the table does not matter. The default route 0.0.0.0/0 matches
everything and is used only when nothing else does.

Before that, when two *sources* offer a route to the very same prefix (say a static route and
OSPF), the router installs the one with the lower **administrative distance** (how much it trusts
the source). Cisco's defaults are used here.

Run:  python lectures/03-routing/examples/longest_prefix_match.py
"""

from __future__ import annotations

import ipaddress
import random

# Cisco IOS default administrative distances
ADMIN_DISTANCE = {"connected": 0, "static": 1, "eBGP": 20, "OSPF": 110, "RIP": 120}

# (prefix, next hop, learned from)
CANDIDATES = [
    ("0.0.0.0/0", "ISP 196.21.45.1", "static"),
    ("10.0.0.0/8", "core 10.255.0.1", "OSPF"),
    ("10.1.0.0/16", "branch-A 10.255.1.1", "OSPF"),
    ("10.1.2.0/24", "lab 10.255.2.1", "OSPF"),
    ("10.1.2.0/24", "lab-backup 10.255.9.1", "RIP"),  # same prefix, less trusted source
    ("10.1.2.128/25", "connected Gi0/2", "connected"),
]


def install(candidates: list[tuple[str, str, str]]) -> dict[ipaddress.IPv4Network, tuple[str, str]]:
    """Build the forwarding table: per prefix, keep the route with the lowest administrative distance."""
    table: dict[ipaddress.IPv4Network, tuple[str, str]] = {}
    for prefix, hop, source in candidates:
        network = ipaddress.ip_network(prefix)
        if network not in table or ADMIN_DISTANCE[source] < ADMIN_DISTANCE[table[network][1]]:
            table[network] = (hop, source)
    return table


def lookup(table: dict[ipaddress.IPv4Network, tuple[str, str]], destination: str) -> tuple[ipaddress.IPv4Network, str]:
    address = ipaddress.ip_address(destination)
    matches = [network for network in table if address in network]
    best = max(matches, key=lambda network: network.prefixlen)  # the longest prefix wins
    return best, table[best][0]


def main() -> None:
    table = install(CANDIDATES)
    print("Forwarding table (after administrative distance chose between sources):")
    for network, (hop, source) in sorted(table.items(), key=lambda item: item[0].prefixlen):
        print(f"  {str(network):<16} via {hop:<24} [{source}, AD {ADMIN_DISTANCE[source]}]")

    print(f"\n{'destination':<16}{'matching prefixes':<64}chosen")
    results = {}
    for destination in ("10.1.2.200", "10.1.2.5", "10.1.99.1", "10.200.0.1", "8.8.8.8"):
        address = ipaddress.ip_address(destination)
        matching = ", ".join(str(n) for n in sorted(table, key=lambda n: n.prefixlen) if address in n)
        best, hop = lookup(table, destination)
        results[destination] = str(best)
        print(f"{destination:<16}{matching:<64}{best} -> {hop}")

    shuffled = list(CANDIDATES)
    random.Random(7).shuffle(shuffled)
    reordered = install(shuffled)
    same = all(lookup(reordered, d)[0] == lookup(table, d)[0] for d in results)
    print(f"\nSame answers with the table entries in a different order: {same}")

    # The claims of the lecture, checked:
    assert results == {
        "10.1.2.200": "10.1.2.128/25",
        "10.1.2.5": "10.1.2.0/24",
        "10.1.99.1": "10.1.0.0/16",
        "10.200.0.1": "10.0.0.0/8",
        "8.8.8.8": "0.0.0.0/0",
    }, "the most specific matching prefix wins"
    assert table[ipaddress.ip_network("10.1.2.0/24")][1] == "OSPF", "OSPF (AD 110) beats RIP (AD 120)"
    assert same, "the order of the entries does not matter"


if __name__ == "__main__":
    main()
