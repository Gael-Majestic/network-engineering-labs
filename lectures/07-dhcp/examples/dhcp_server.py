"""Lecture 7, example 1: a DHCP server, its leases, and the DORA exchange.

A small office network 192.168.10.0/24 with a DHCP server handing out 192.168.10.100-104. We follow:

1. three laptops joining: Discover, Offer, Request, Ack (DORA);
2. a renewal at T1 (half the lease time), unicast to the server;
3. a printer with a reservation: always the same address;
4. a phone that leaves without releasing its address: the address returns to the pool only when the
   lease expires;
5. pool exhaustion: when every address is leased, a new client gets no offer at all;
6. a relay agent: one server serving a second subnet, choosing the scope from the relay's address.

Run:  python lectures/07-dhcp/examples/dhcp_server.py
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field


@dataclass
class Scope:
    """One subnet's settings: the pool of addresses and the options handed out with them."""

    network: ipaddress.IPv4Network
    first: ipaddress.IPv4Address
    last: ipaddress.IPv4Address
    router: str
    dns: str
    lease_seconds: int = 3600
    reservations: dict[str, str] = field(default_factory=dict)  # MAC -> fixed address

    def pool(self) -> list[str]:
        start, end = int(self.first), int(self.last)
        return [str(ipaddress.IPv4Address(n)) for n in range(start, end + 1)]


@dataclass
class Lease:
    mac: str
    ip: str
    expires: float


@dataclass
class DhcpServer:
    scopes: list[Scope]
    leases: dict[str, Lease] = field(default_factory=dict)  # ip -> lease
    log: list[str] = field(default_factory=list)

    def _scope_for(self, giaddr: str | None) -> Scope:
        """Without a relay, the server's own subnet; with a relay, the subnet containing giaddr."""
        if giaddr is None:
            return self.scopes[0]
        return next(s for s in self.scopes if ipaddress.ip_address(giaddr) in s.network)

    def _free(self, ip: str, mac: str, now: float) -> bool:
        lease = self.leases.get(ip)
        return lease is None or lease.mac == mac or lease.expires <= now

    def discover(self, mac: str, now: float, giaddr: str | None = None) -> str | None:
        scope = self._scope_for(giaddr)
        if mac in scope.reservations:
            return scope.reservations[mac]
        for lease in self.leases.values():  # a client that already has a lease gets the same address
            if lease.mac == mac and lease.expires > now and ipaddress.ip_address(lease.ip) in scope.network:
                return lease.ip
        reserved = set(scope.reservations.values())
        for ip in scope.pool():
            if ip not in reserved and self._free(ip, mac, now):
                return ip
        return None  # pool exhausted: the server stays silent

    def request(self, mac: str, ip: str, now: float, giaddr: str | None = None) -> str:
        scope = self._scope_for(giaddr)
        if not self._free(ip, mac, now) or ipaddress.ip_address(ip) not in scope.network:
            return "NAK"
        self.leases[ip] = Lease(mac, ip, now + scope.lease_seconds)
        return "ACK"

    def release(self, mac: str, ip: str) -> None:
        if ip in self.leases and self.leases[ip].mac == mac:
            del self.leases[ip]


def dora(server: DhcpServer, name: str, mac: str, now: float, giaddr: str | None = None) -> str | None:
    via = f" (via relay {giaddr})" if giaddr else ""
    offered = server.discover(mac, now, giaddr)
    print(f"  t={now:>6.0f}s  {name:<8} DISCOVER  broadcast from {mac}{via}")
    if offered is None:
        print(f"  t={now:>6.0f}s  server   (no OFFER: no free address)")
        return None
    scope = server._scope_for(giaddr)
    print(
        f"  t={now:>6.0f}s  server   OFFER     {offered}, router {scope.router}, DNS {scope.dns}, lease {scope.lease_seconds}s"
    )
    print(f"  t={now:>6.0f}s  {name:<8} REQUEST   broadcast: 'I accept {offered}'")
    answer = server.request(mac, offered, now, giaddr)
    print(f"  t={now:>6.0f}s  server   {answer:<9} {name} now uses {offered}")
    return offered


def main() -> None:
    office = Scope(
        network=ipaddress.ip_network("192.168.10.0/24"),
        first=ipaddress.ip_address("192.168.10.100"),
        last=ipaddress.ip_address("192.168.10.104"),
        router="192.168.10.1",
        dns="192.168.10.1",
        reservations={"aa:bb:cc:00:00:99": "192.168.10.50"},  # the printer
    )
    warehouse = Scope(
        network=ipaddress.ip_network("10.20.0.0/24"),
        first=ipaddress.ip_address("10.20.0.100"),
        last=ipaddress.ip_address("10.20.0.150"),
        router="10.20.0.1",
        dns="192.168.10.1",
    )
    server = DhcpServer([office, warehouse])

    print("1. Three laptops join the office network (DORA)")
    addresses = {
        name: dora(server, name, f"02:00:00:00:00:0{i}", 0)
        for i, name in enumerate(["laptop1", "laptop2", "laptop3"], 1)
    }

    print("\n2. Renewal at T1 = 50% of the lease (unicast REQUEST to the server)")
    t1 = office.lease_seconds / 2
    for i, name in enumerate(["laptop1", "laptop2", "laptop3"], 1):  # every client still present renews
        renewed = server.request(f"02:00:00:00:00:0{i}", addresses[name], t1)
        print(f"  t={t1:>6.0f}s  {name}  REQUEST   unicast renewal of {addresses[name]} -> {renewed}")
    print(f"           their leases now expire at t={server.leases[addresses['laptop1']].expires:.0f}s")

    print("\n3. The printer always gets its reserved address")
    printer_first = dora(server, "printer", "aa:bb:cc:00:00:99", 10)
    printer_again = server.discover("aa:bb:cc:00:00:99", 5000)

    print("\n4. A phone joins, then leaves without releasing its address")
    phone_ip = dora(server, "phone", "02:00:00:00:00:0a", 100)
    print("  (the phone walks out of the building; no RELEASE is sent)")
    tablet_ip = dora(server, "tablet", "02:00:00:00:00:0b", 200)
    server.request("02:00:00:00:00:0b", tablet_ip, 2000)  # the tablet stays and renews at its T1
    late = dora(server, "laptop4", "02:00:00:00:00:0c", 300)
    print("  ... the phone's lease expires at t=3700s; its address is free again")
    after_expiry = dora(server, "laptop4", "02:00:00:00:00:0c", 3800)

    print("\n5. Pool exhausted: every address is leased, nobody new gets an offer")
    exhausted = dora(server, "guest", "02:00:00:00:00:0d", 3900)

    print("\n6. A relay agent forwards a DISCOVER from the warehouse subnet (giaddr = 10.20.0.1)")
    scanner_ip = dora(server, "scanner", "02:00:00:00:00:0e", 4000, giaddr="10.20.0.1")

    print("\nLease table:")
    for ip, lease in sorted(server.leases.items(), key=lambda item: ipaddress.ip_address(item[0])):
        print(f"  {ip:<15} {lease.mac}  expires t={lease.expires:.0f}s")

    # The claims of the lecture, checked:
    assert addresses == {"laptop1": "192.168.10.100", "laptop2": "192.168.10.101", "laptop3": "192.168.10.102"}
    assert renewed == "ACK" and server.leases["192.168.10.100"].expires == t1 + 3600, "renewal extends the lease"
    assert printer_first == printer_again == "192.168.10.50", "a reservation always gives the same address"
    assert phone_ip == "192.168.10.103" and tablet_ip == "192.168.10.104" and late is None
    assert after_expiry == "192.168.10.103", "the unreleased address returns only after its lease expires"
    assert exhausted is None, "an exhausted pool means no OFFER"
    assert scanner_ip == "10.20.0.100", "the relay's giaddr selects the warehouse scope"


if __name__ == "__main__":
    main()
