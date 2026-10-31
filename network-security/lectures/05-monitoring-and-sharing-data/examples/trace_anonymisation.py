"""Lecture 5, example 2: why anonymising IP addresses does not make a traffic trace safe to share.

A company wants to publish one day of flow records from its network 10.20.0.0/16 for research.

1. Hashing each address with SHA-256 looks irreversible. But the input space is tiny: an attacker
   hashes every address of the /16 (65,536 of them) and looks each hash up.
2. Prefix-preserving anonymisation (the idea of Crypto-PAn; Xu et al., 2002) maps addresses with a
   keyed function so that two addresses sharing their first k bits map to two addresses sharing
   exactly their first k bits. Researchers keep the subnet structure; the key stays secret.
3. Injection attack: before the capture, the attacker sends five SYNs to unusual ports of one public
   host. In the published trace the pattern is easy to find, which reveals that host's anonymised
   address, and through prefix preservation, which anonymised hosts share its subnet.

Run:  python lectures/05-monitoring-and-sharing-data/examples/trace_anonymisation.py
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import random

NETWORK = ipaddress.ip_network("10.20.0.0/16")
PROBE_PORTS = (7001, 7002, 7003, 7004, 7005)
TARGET = "10.20.3.53"  # the company's public DNS server: its address is in the public DNS anyway


def sha256_ip(address: str) -> str:
    return hashlib.sha256(address.encode()).hexdigest()


class PrefixPreserving:
    """Bit i of the output is bit i of the input XOR a keyed pseudo-random function of bits 0..i-1."""

    def __init__(self, key: bytes) -> None:
        self.key = key

    def __call__(self, address: str) -> str:
        bits = format(int(ipaddress.ip_address(address)), "032b")
        out = []
        for i in range(32):
            flip = hmac.new(self.key, bits[:i].encode(), hashlib.sha256).digest()[0] & 1
            out.append(str(int(bits[i]) ^ flip))
        return str(ipaddress.ip_address(int("".join(out), 2)))


def common_prefix(a: str, b: str) -> int:
    x = int(ipaddress.ip_address(a)) ^ int(ipaddress.ip_address(b))
    return 32 - x.bit_length()


def main() -> None:
    rng = random.Random(13)
    hosts = sorted(
        {f"10.20.{rng.choice([1, 2, 3, 7, 12, 40, 41, 200])}.{rng.randint(2, 254)}" for _ in range(220)} | {TARGET}
    )

    print("1. Hashed addresses, reversed by enumeration")
    published = {sha256_ip(h) for h in hosts}
    table = {sha256_ip(str(a)): str(a) for a in NETWORK}
    recovered = {table[h] for h in published if h in table}
    print(
        f"   {len(published)} hashed addresses published; {len(recovered)} recovered by hashing all {NETWORK.num_addresses:,} candidates"
    )
    assert recovered == set(hosts), "a hash of a small input space is a lookup table away from the original"

    print("\n2. Prefix-preserving anonymisation keeps the subnet structure")
    anon = PrefixPreserving(rng.randbytes(32))  # seeded so the output is reproducible; a publisher uses secrets
    for a, b in [("10.20.3.53", "10.20.3.99"), ("10.20.3.53", "10.20.200.1"), ("10.20.3.53", "192.0.2.1")]:
        print(
            f"   {a:<11} vs {b:<12} share {common_prefix(a, b):>2} bits -> {anon(a):<15} vs {anon(b):<15} share {common_prefix(anon(a), anon(b)):>2} bits"
        )
    pairs = [(rng.choice(hosts), rng.choice(hosts)) for _ in range(200)]
    assert all(common_prefix(a, b) == common_prefix(anon(a), anon(b)) for a, b in pairs)

    print("\n3. Injection attack on the published trace")
    flows = [(rng.choice(hosts), rng.choice(hosts), rng.choice([53, 80, 443, 445, 3389])) for _ in range(5000)]
    flows += [("198.51.100.66", TARGET, port) for port in PROBE_PORTS]  # sent by the attacker beforehand
    rng.shuffle(flows)
    mapping = {h: anon(h) for h in hosts}  # the publisher's mapping; only the key could rebuild it
    trace = [(mapping.get(s, s), mapping[d], port) for s, d, port in flows]

    probed = {d for _, d, port in trace if port in PROBE_PORTS}
    (found,) = probed
    print(f"   the only host receiving ports {PROBE_PORTS[0]}-{PROBE_PORTS[-1]} is {found}: that is {TARGET}")
    anonymised_hosts = set(mapping.values())
    same_24 = {h for h in anonymised_hosts if common_prefix(h, found) >= 24}
    same_16 = {h for h in anonymised_hosts if common_prefix(h, found) >= 16}
    print(f"   {len(same_24)} anonymised hosts share its first 24 bits: all of them are in 10.20.3.0/24")
    print(f"   {len(same_16)} share its first 16 bits: the whole company network is now identified as 10.20.0.0/16")
    assert found == anon(TARGET)
    assert {h for h in hosts if h.startswith("10.20.3.")} == {h for h in hosts if mapping[h] in same_24}


if __name__ == "__main__":
    main()
