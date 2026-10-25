"""Lecture 2, example 2: NAT (port address translation) and IPv6 addresses.

1. NAT. Three laptops with private addresses share one public address. The router rewrites the
   source address and port of every outgoing packet and remembers the mapping, so replies find their
   way back. A packet from the internet that matches no mapping has nowhere to go and is dropped:
   NAT is why you cannot simply connect *to* a device at home.
2. IPv6. The same ideas with 128-bit addresses: the compressed notation (RFC 5952), the /64 subnet
   used on every LAN, and the interface identifier a host can derive from its MAC address (modified
   EUI-64, RFC 4291).

Run:  python lectures/02-ip-addressing/examples/nat_and_ipv6.py
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

PUBLIC_IP = "196.21.45.10"


@dataclass
class NatRouter:
    public_ip: str
    next_port: int = 40000
    outbound: dict[tuple[str, int, str, int], int] = field(default_factory=dict)  # flow -> public port
    inbound: dict[int, tuple[str, int]] = field(default_factory=dict)  # public port -> inside host

    def send_out(self, src: str, sport: int, dst: str, dport: int) -> tuple[str, int]:
        key = (src, sport, dst, dport)
        if key not in self.outbound:
            self.outbound[key] = self.next_port
            self.inbound[self.next_port] = (src, sport)
            self.next_port += 1
        return self.public_ip, self.outbound[key]

    def receive_in(self, dport: int) -> tuple[str, int] | None:
        return self.inbound.get(dport)  # None: no mapping, packet dropped


def modified_eui64(mac: str) -> str:
    """Interface ID from a MAC: insert ff:fe in the middle and flip the universal/local bit."""
    octets = [int(b, 16) for b in mac.split(":")]
    octets[0] ^= 0x02
    eui = octets[:3] + [0xFF, 0xFE] + octets[3:]
    return ":".join(f"{eui[i] << 8 | eui[i + 1]:x}" for i in range(0, 8, 2))


def main() -> None:
    print("1. NAT: three private hosts, one public address")
    nat = NatRouter(PUBLIC_IP)
    flows = [("192.168.1.10", 51000, "142.250.74.4", 443), ("192.168.1.11", 51000, "142.250.74.4", 443),
             ("192.168.1.12", 60123, "1.1.1.1", 53)]  # fmt: skip
    print("   inside source         ->  outside source        destination")
    translated = []
    for src, sport, dst, dport in flows:
        public = nat.send_out(src, sport, dst, dport)
        translated.append(public)
        print(f"   {src}:{sport:<6} ->  {public[0]}:{public[1]:<6} {dst}:{dport}")
    reply_to = nat.receive_in(40001)
    unsolicited = nat.receive_in(8080)
    print(f"   reply arriving at {PUBLIC_IP}:40001 -> forwarded to {reply_to[0]}:{reply_to[1]}" if reply_to else "")
    print(f"   unsolicited packet to {PUBLIC_IP}:8080 -> {'forwarded' if unsolicited else 'no mapping, dropped'}")
    private = all(ipaddress.ip_address(src).is_private for src, *_ in flows)
    print(f"   inside addresses are RFC 1918 private: {private}; the public one is not: "
          f"{not ipaddress.ip_address(PUBLIC_IP).is_private}")  # fmt: skip

    print("\n2. IPv6")
    full = "2001:0db8:0000:0000:0000:ff00:0042:8329"
    short = ipaddress.IPv6Address(full).compressed
    print(f"   {full}  is written  {short}")
    site = ipaddress.ip_network("2001:db8:abcd::/48")
    lans = 2 ** (64 - site.prefixlen)
    print(f"   a /48 site prefix holds {lans:,} /64 LANs; each /64 holds 2^64 = {2**64:,} addresses")
    mac = "00:1a:2b:3c:4d:5e"
    iid = modified_eui64(mac)
    address = ipaddress.IPv6Address(f"2001:db8:abcd:12:{iid}")  # /64 prefix + 64-bit interface ID
    print(f"   MAC {mac} -> interface ID {iid} -> SLAAC address {address}")
    link_local = ipaddress.IPv6Address(f"fe80::{iid}")
    print(f"   link-local {link_local} (is_link_local={link_local.is_link_local})")

    # The claims of the lecture, checked:
    assert translated[0][0] == translated[1][0] == PUBLIC_IP, "many inside hosts share one public IP"
    assert translated[0][1] != translated[1][1], "same inside port on two hosts -> different public ports"
    assert reply_to == ("192.168.1.11", 51000), "replies are translated back using the table"
    assert unsolicited is None, "inbound connections with no mapping are dropped"
    assert short == "2001:db8::ff00:42:8329", "leading zeros dropped, longest zero run becomes ::"
    assert lans == 65536
    assert iid == "21a:2bff:fe3c:4d5e", "ff:fe inserted, universal/local bit flipped (00 -> 02)"


if __name__ == "__main__":
    main()
