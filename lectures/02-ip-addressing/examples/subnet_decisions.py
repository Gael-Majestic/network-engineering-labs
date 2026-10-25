"""Lecture 2, example 1: what a subnet mask is for, and planning addresses with VLSM.

1. A host configured as 192.168.10.77/26 must decide, for every packet, whether the destination is
   on its own subnet (deliver directly, ARP for the destination) or not (send to the default
   gateway). The decision is one AND operation with the mask.
2. A school gets 10.20.0.0/22 and needs subnets for 300 staff devices, 200 student devices, 50
   servers and two point-to-point router links. VLSM gives each the smallest block that fits.
3. The four /24s of a branch office summarise into one route.

Every result is cross-checked against Python's standard ``ipaddress`` module.

Run:  python lectures/02-ip-addressing/examples/subnet_decisions.py
"""

from __future__ import annotations

import ipaddress

from netlabs.subnet import Subnet, int_to_ip, ip_to_int, summarize
from netlabs.vlsm import plan, utilisation

HOST = "192.168.10.77/26"
GATEWAY = "192.168.10.65"


def next_hop(host_cidr: str, destination: str) -> str:
    address, prefix = host_cidr.split("/")
    mask = Subnet(0, int(prefix)).mask
    if ip_to_int(destination) & mask == ip_to_int(address) & mask:  # same network bits?
        return destination  # on-link: ARP for the destination itself
    return GATEWAY  # off-link: ARP for the router


def main() -> None:
    subnet = Subnet.parse(HOST, strict=False)
    print(f"1. Host {HOST}")
    for key, value in subnet.describe().items():
        print(f"   {key:<13}{value}")
    reference = ipaddress.ip_interface(HOST).network
    assert str(subnet) == str(reference) and int_to_ip(subnet.broadcast) == str(reference.broadcast_address)

    print("\n   destination      same subnet?  frame goes to")
    decisions = {}
    for destination in ("192.168.10.100", "192.168.10.127", "192.168.10.130", "8.8.8.8"):
        hop = next_hop(HOST, destination)
        decisions[destination] = hop
        local = ipaddress.ip_address(destination) in reference
        print(f"   {destination:<17}{'yes' if local else 'no':<14}{hop}")
        assert (hop == destination) == local, "the AND-with-mask test agrees with ipaddress"

    print("\n2. VLSM plan for 10.20.0.0/22")
    base = Subnet.parse("10.20.0.0/22")
    needs = {"Staff": 300, "Students": 200, "Servers": 50, "Link-R1-R2": 2, "Link-R1-R3": 2}
    allocations = plan(base, needs, point_to_point=True)
    for a in allocations:
        print(f"   {a.name:<12}{a.hosts_needed:>4} hosts -> {str(a.subnet):<17}{a.subnet.usable_hosts:>4} usable")
    used = utilisation(allocations, base)
    print(f"   {used:.0%} of the /22 allocated; the rest stays free for growth")

    print("\n3. Route summarisation")
    branch = [Subnet.parse(f"172.16.{n}.0/24") for n in range(4, 8)]
    summary = summarize(branch)
    print(f"   {', '.join(map(str, branch))}  ->  {', '.join(map(str, summary))}")

    # The claims of the lecture, checked:
    assert decisions["192.168.10.130"] == GATEWAY, ".130 looks close but is in the next /26: off-link"
    assert decisions["192.168.10.127"] == "192.168.10.127", "the broadcast address is on-link"
    blocks = [ipaddress.ip_network(str(a.subnet)) for a in allocations]
    assert all(not x.overlaps(y) for i, x in enumerate(blocks) for y in blocks[i + 1 :]), "no overlaps"
    assert all(a.subnet.usable_hosts >= a.hosts_needed for a in allocations), "every subnet is big enough"
    assert [str(s) for s in summary] == ["172.16.4.0/22"], "four aligned /24s make one /22"
    collapsed = ipaddress.collapse_addresses(ipaddress.ip_network(str(s)) for s in branch)
    assert [str(n) for n in collapsed] == ["172.16.4.0/22"]


if __name__ == "__main__":
    main()
