"""IPv4 addressing from first principles: parsing, masks, subnetting and route summarisation.

The standard library's ``ipaddress`` module does all of this already; here every operation is
written with plain integer and bit arithmetic so the mechanics are visible. The tests check the
results against ``ipaddress`` on thousands of random cases.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

MAX = 0xFFFFFFFF


def ip_to_int(text: str) -> int:
    """Convert dotted-quad text such as ``"192.168.1.10"`` to a 32-bit integer."""
    parts = text.strip().split(".")
    if len(parts) != 4:
        raise ValueError(f"not an IPv4 address: {text!r}")
    value = 0
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part[0] == "0"):
            raise ValueError(f"invalid octet {part!r} in {text!r}")
        octet = int(part)
        if octet > 255:
            raise ValueError(f"octet out of range in {text!r}")
        value = (value << 8) | octet
    return value


def int_to_ip(value: int) -> str:
    """Convert a 32-bit integer to dotted-quad text."""
    if not 0 <= value <= MAX:
        raise ValueError(f"not a 32-bit value: {value}")
    return ".".join(str((value >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def prefix_to_mask(prefix: int) -> int:
    """``/24`` -> ``0xFFFFFF00``: ``prefix`` ones followed by zeros."""
    if not 0 <= prefix <= 32:
        raise ValueError(f"prefix length must be 0-32, got {prefix}")
    return (MAX << (32 - prefix)) & MAX


def mask_to_prefix(mask: int) -> int:
    """``0xFFFFFF00`` -> ``24``. Rejects masks whose ones are not contiguous."""
    inverted = ~mask & MAX
    # A valid mask inverted is 2**k - 1, so adding one leaves a single bit set.
    if inverted & (inverted + 1):
        raise ValueError(f"non-contiguous mask {int_to_ip(mask)}")
    return 32 - inverted.bit_length()


@dataclass(frozen=True, order=True)
class Subnet:
    """An IPv4 network: a base address with all host bits zero, and a prefix length."""

    network: int
    prefix: int

    def __post_init__(self) -> None:
        if not 0 <= self.prefix <= 32:
            raise ValueError(f"prefix length must be 0-32, got {self.prefix}")
        if self.network & ~self.mask & MAX:
            raise ValueError(f"host bits set in {int_to_ip(self.network)}/{self.prefix}")

    @classmethod
    def parse(cls, text: str, strict: bool = True) -> Subnet:
        """Parse ``"10.1.2.0/24"`` or ``"10.1.2.0 255.255.255.0"``.

        With ``strict=False`` an address inside the network (``"10.1.2.77/24"``) is accepted
        and reduced to its network address, as a router does when you type an interface address.
        """
        if "/" in text:
            addr_text, prefix_text = text.split("/", 1)
            if not prefix_text.isdigit():
                raise ValueError(f"invalid prefix in {text!r}")
            prefix = int(prefix_text)
        elif " " in text.strip():
            addr_text, mask_text = text.split()
            prefix = mask_to_prefix(ip_to_int(mask_text))
        else:
            addr_text, prefix = text, 32
        address = ip_to_int(addr_text)
        mask = prefix_to_mask(prefix)
        if strict and address & ~mask & MAX:
            raise ValueError(f"{text!r} has host bits set; did you mean {int_to_ip(address & mask)}/{prefix}?")
        return cls(address & mask, prefix)

    @property
    def mask(self) -> int:
        return prefix_to_mask(self.prefix)

    @property
    def wildcard(self) -> int:
        """The inverse mask used in ACLs and OSPF network statements."""
        return ~self.mask & MAX

    @property
    def broadcast(self) -> int:
        return self.network | self.wildcard

    @property
    def num_addresses(self) -> int:
        return 1 << (32 - self.prefix)

    @property
    def usable_hosts(self) -> int:
        """Addresses that can be given to hosts.

        Normally the network and broadcast addresses are reserved. A /31 is the exception:
        RFC 3021 lets both addresses be used on point-to-point links. A /32 is a single host.
        """
        if self.prefix == 32:
            return 1
        if self.prefix == 31:
            return 2
        return self.num_addresses - 2

    @property
    def first_host(self) -> int:
        return self.network if self.prefix >= 31 else self.network + 1

    @property
    def last_host(self) -> int:
        return self.broadcast if self.prefix >= 31 else self.broadcast - 1

    def __contains__(self, address: int | str) -> bool:
        if isinstance(address, str):
            address = ip_to_int(address)
        return address & self.mask == self.network

    def overlaps(self, other: Subnet) -> bool:
        shorter = min(self.prefix, other.prefix)
        mask = prefix_to_mask(shorter)
        return self.network & mask == other.network & mask

    def subnets(self, new_prefix: int) -> Iterator[Subnet]:
        """Split into equal subnets of length ``new_prefix``."""
        if not self.prefix <= new_prefix <= 32:
            raise ValueError(f"cannot split /{self.prefix} into /{new_prefix}")
        step = 1 << (32 - new_prefix)
        for base in range(self.network, self.broadcast + 1, step):
            yield Subnet(base, new_prefix)

    def supernet(self) -> Subnet:
        """The network one bit shorter that contains this one."""
        if self.prefix == 0:
            raise ValueError("0.0.0.0/0 has no supernet")
        prefix = self.prefix - 1
        return Subnet(self.network & prefix_to_mask(prefix), prefix)

    def describe(self) -> dict[str, str]:
        """The values a network engineer reads off a subnet calculator."""
        return {
            "network": f"{int_to_ip(self.network)}/{self.prefix}",
            "mask": int_to_ip(self.mask),
            "wildcard": int_to_ip(self.wildcard),
            "broadcast": int_to_ip(self.broadcast),
            "first host": int_to_ip(self.first_host),
            "last host": int_to_ip(self.last_host),
            "addresses": str(self.num_addresses),
            "usable hosts": str(self.usable_hosts),
            "binary mask": ".".join(f"{(self.mask >> s) & 0xFF:08b}" for s in (24, 16, 8, 0)),
        }

    def __str__(self) -> str:
        return f"{int_to_ip(self.network)}/{self.prefix}"


def summarize(networks: Iterable[Subnet]) -> list[Subnet]:
    """Collapse networks into the fewest covering prefixes (route aggregation).

    Two networks merge when they are the two halves of the same supernet, and a network is
    dropped when another one already covers it. The loop repeats until nothing changes.
    """
    result = sorted(set(networks))
    changed = True
    while changed:
        changed = False
        merged: list[Subnet] = []
        for net in result:
            if merged and net.overlaps(merged[-1]):
                # Sorted order puts the covering (shorter) network first when bases are equal.
                if net.prefix < merged[-1].prefix:
                    merged[-1] = net
                changed = changed or net != merged[-1]
                continue
            if (
                merged
                and merged[-1].prefix == net.prefix
                and merged[-1].prefix > 0
                and merged[-1].supernet() == net.supernet()
            ):
                merged[-1] = net.supernet()
                changed = True
                continue
            merged.append(net)
        result = sorted(set(merged))
    return result
