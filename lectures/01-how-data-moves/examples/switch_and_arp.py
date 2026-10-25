"""Lecture 1, example 2: how a switch learns, and how ARP finds a MAC address.

Four hosts hang off one Ethernet switch. Host A (192.168.1.10) wants to send an IP packet to host B
(192.168.1.20). It knows B's IP address but not its MAC address, so:

1. A broadcasts an ARP request "who has 192.168.1.20?" (RFC 826). The switch has never seen any
   frame, so it floods the broadcast out of every other port, and learns that A is on port 1.
2. Only B answers, with a unicast ARP reply. The switch already knows where A is, so it forwards
   the reply out of port 1 only, and learns that B is on port 2.
3. A sends the IP packet to B's MAC. The switch forwards it on port 2 only; hosts C and D never see
   it. A also caches B's MAC, so the next packet needs no ARP at all.

Run:  python lectures/01-how-data-moves/examples/switch_and_arp.py
"""

from __future__ import annotations

from dataclasses import dataclass, field

BROADCAST = "ff:ff:ff:ff:ff:ff"


@dataclass
class Frame:
    src_mac: str
    dst_mac: str
    kind: str  # "ARP request", "ARP reply" or "IPv4"
    detail: str


@dataclass
class Host:
    name: str
    mac: str
    ip: str
    arp_cache: dict[str, str] = field(default_factory=dict)
    received: list[Frame] = field(default_factory=list)


@dataclass
class Switch:
    ports: dict[int, Host]
    mac_table: dict[str, int] = field(default_factory=dict)  # MAC address -> port
    flooded: int = 0
    forwarded: int = 0

    def receive(self, in_port: int, frame: Frame) -> list[int]:
        self.mac_table[frame.src_mac] = in_port  # learn: the sender lives behind this port
        out_port = self.mac_table.get(frame.dst_mac)
        if frame.dst_mac == BROADCAST or out_port is None:
            out_ports = [p for p in self.ports if p != in_port]  # broadcast or unknown: flood
            self.flooded += 1
        else:
            out_ports = [out_port]  # known unicast: one port only
            self.forwarded += 1
        for port in out_ports:
            self.ports[port].received.append(frame)
        return out_ports


def main() -> None:
    hosts = {
        1: Host("A", "02:00:00:00:00:0a", "192.168.1.10"),
        2: Host("B", "02:00:00:00:00:0b", "192.168.1.20"),
        3: Host("C", "02:00:00:00:00:0c", "192.168.1.30"),
        4: Host("D", "02:00:00:00:00:0d", "192.168.1.40"),
    }
    a, b, c, d = hosts[1], hosts[2], hosts[3], hosts[4]
    switch = Switch(hosts)

    def show(step: str, out_ports: list[int]) -> None:
        names = ", ".join(hosts[p].name for p in out_ports)
        table = {hosts[p].name: p for p in switch.mac_table.values()}
        print(f"{step:<52} -> out of port(s) {out_ports} ({names}); MAC table {table}")

    request = Frame(a.mac, BROADCAST, "ARP request", f"who has {b.ip}? tell {a.ip}")
    show("1. A broadcasts an ARP request for 192.168.1.20", switch.receive(1, request))

    a.arp_cache[b.ip] = b.mac  # B answers; A stores the mapping
    reply = Frame(b.mac, a.mac, "ARP reply", f"{b.ip} is at {b.mac}")
    show("2. B replies (unicast) with its MAC address", switch.receive(2, reply))

    packet = Frame(a.mac, a.arp_cache[b.ip], "IPv4", "the actual data")
    show("3. A sends the IP packet to B's MAC", switch.receive(1, packet))

    print(f"\nA's ARP cache: {a.arp_cache}")
    print(f"frames flooded: {switch.flooded}, forwarded to a single port: {switch.forwarded}")
    print(f"C received {[f.kind for f in c.received]}, D received {[f.kind for f in d.received]}")

    # The claims of the lecture, checked:
    assert switch.flooded == 1, "only the broadcast was flooded"
    assert [f.kind for f in c.received] == ["ARP request"], "C saw the broadcast but not the unicast traffic"
    assert [f.kind for f in b.received] == ["ARP request", "IPv4"], "B got the request and the data"
    assert switch.mac_table == {a.mac: 1, b.mac: 2}, "the switch learned from source addresses"
    assert a.arp_cache == {b.ip: b.mac}, "the next packet to B needs no ARP"


if __name__ == "__main__":
    main()
