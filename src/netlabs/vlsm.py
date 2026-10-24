"""Variable-length subnet masking (VLSM): carve one address block into right-sized subnets.

The classic method: sort the requirements from largest to smallest, give each one the smallest
block that holds its hosts, and place the blocks one after another. Because every block size is a
power of two and the blocks arrive in decreasing size, each block starts on a boundary that is a
multiple of its own size, so no address is wasted between them.
"""

from __future__ import annotations

from dataclasses import dataclass

from .subnet import Subnet


@dataclass(frozen=True)
class Allocation:
    name: str
    hosts_needed: int
    subnet: Subnet

    @property
    def spare(self) -> int:
        return self.subnet.usable_hosts - self.hosts_needed


def prefix_for_hosts(hosts: int, point_to_point: bool = False) -> int:
    """The longest prefix whose subnet still holds ``hosts`` usable addresses.

    With ``point_to_point=True`` a two-host link gets a /31 (RFC 3021) instead of a /30.
    """
    if hosts < 1:
        raise ValueError("a subnet needs at least one host")
    if hosts == 1:
        return 32
    if hosts == 2 and point_to_point:
        return 31
    prefix = 30
    while prefix > 0 and Subnet(0, prefix).usable_hosts < hosts:
        prefix -= 1
    if Subnet(0, prefix).usable_hosts < hosts:
        raise ValueError(f"{hosts} hosts do not fit in any IPv4 subnet")
    return prefix


def plan(base: Subnet, requirements: dict[str, int], point_to_point: bool = False) -> list[Allocation]:
    """Allocate one subnet per requirement inside ``base``, largest first.

    Raises ``ValueError`` if the block is too small; the message says how many addresses are
    missing, which is what you need to ask for a bigger block.
    """
    order = sorted(requirements.items(), key=lambda item: (-item[1], item[0]))
    allocations: list[Allocation] = []
    cursor = base.network
    end = base.broadcast + 1
    for name, hosts in order:
        prefix = prefix_for_hosts(hosts, point_to_point)
        size = 1 << (32 - prefix)
        start = (cursor + size - 1) // size * size  # align to the block size
        if start + size > end:
            needed = sum(1 << (32 - prefix_for_hosts(h, point_to_point)) for h in requirements.values())
            raise ValueError(f"{base} ({base.num_addresses} addresses) is too small: the plan needs {needed} addresses")
        allocations.append(Allocation(name, hosts, Subnet(start, prefix)))
        cursor = start + size
    return allocations


def utilisation(allocations: list[Allocation], base: Subnet) -> float:
    """Share of the base block's addresses that the allocated subnets occupy."""
    used = sum(a.subnet.num_addresses for a in allocations)
    return used / base.num_addresses
