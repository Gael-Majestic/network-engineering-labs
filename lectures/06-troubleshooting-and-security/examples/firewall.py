"""Lecture 6, example 2: firewall rules, first match, stateless versus stateful.

A small office lets its users browse the web (outbound TCP 443) and publishes one web server. We
test three rule sets against the same packets:

1. A stateless ACL with a rule-order mistake: "deny everything" sits above the permits. Rules are
   evaluated top-down and the **first match wins**, so the permits are never reached.
2. A correct stateless ACL. To let replies from web servers back in, it must allow *any* packet with
   source port 443 to *any* high port, so an attacker who simply sets source port 443 gets in too.
3. A stateful firewall. It records every connection a user opens (connection tracking) and lets in
   only packets that belong to one of them. The attacker's packet matches no connection: dropped.

Run:  python lectures/06-troubleshooting-and-security/examples/firewall.py
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

LAN = ipaddress.ip_network("10.0.0.0/24")
WEB_SERVER = "10.0.0.80"


@dataclass(frozen=True)
class Packet:
    src: str
    sport: int
    dst: str
    dport: int
    direction: str  # "out" (from the LAN) or "in" (from the internet)
    label: str


@dataclass(frozen=True)
class Rule:
    action: str  # "permit" or "deny"
    direction: str
    src: str = "any"
    dst: str = "any"
    sport: tuple[int, int] = (0, 65535)
    dport: tuple[int, int] = (0, 65535)

    def matches(self, p: Packet) -> bool:
        def addr_ok(rule: str, addr: str) -> bool:
            return rule == "any" or ipaddress.ip_address(addr) in ipaddress.ip_network(rule)

        return (
            p.direction == self.direction
            and addr_ok(self.src, p.src)
            and addr_ok(self.dst, p.dst)
            and self.sport[0] <= p.sport <= self.sport[1]
            and self.dport[0] <= p.dport <= self.dport[1]
        )


def acl_decision(rules: list[Rule], packet: Packet) -> str:
    for rule in rules:  # top-down, first match wins
        if rule.matches(packet):
            return rule.action
    return "deny"  # the implicit "deny all" at the end of every ACL


@dataclass
class StatefulFirewall:
    rules: list[Rule]  # policy for NEW connections only
    connections: set[tuple[str, int, str, int]] = field(default_factory=set)

    def decide(self, p: Packet) -> str:
        if (p.dst, p.dport, p.src, p.sport) in self.connections:
            return "permit"  # a reply on a tracked connection
        if acl_decision(self.rules, p) == "permit":
            self.connections.add((p.src, p.sport, p.dst, p.dport))  # remember the new connection
            return "permit"
        return "deny"


TRAFFIC = [
    Packet("10.0.0.23", 51000, "142.250.74.4", 443, "out", "user opens https://www.google.com"),
    Packet("142.250.74.4", 443, "10.0.0.23", 51000, "in", "  the web server's reply"),
    Packet("203.0.113.66", 50123, WEB_SERVER, 443, "in", "visitor connects to our web server"),
    Packet(WEB_SERVER, 443, "203.0.113.66", 50123, "out", "  our server's reply"),
    Packet("198.51.100.7", 443, "10.0.0.23", 3389, "in", "attacker, source port 443, to RDP"),
    Packet("198.51.100.7", 40000, "10.0.0.23", 22, "in", "attacker to SSH"),
]

WRONG_ORDER = [
    Rule("deny", "in"),
    Rule("permit", "in", dst=f"{WEB_SERVER}/32", dport=(443, 443)),
    Rule("permit", "out", src=str(LAN)),
]
STATELESS = [
    Rule("permit", "in", dst=f"{WEB_SERVER}/32", dport=(443, 443)),  # publish the web server
    Rule("permit", "in", sport=(443, 443), dport=(1024, 65535)),  # replies from web servers (and fakes!)
    Rule("permit", "out", src=str(LAN)),
    Rule("deny", "in"),
]
STATEFUL_POLICY = [
    Rule("permit", "in", dst=f"{WEB_SERVER}/32", dport=(443, 443)),
    Rule("permit", "out", src=str(LAN)),
]  # nothing about replies: connection tracking handles them


def main() -> None:
    stateful = StatefulFirewall(STATEFUL_POLICY)
    results = {}
    print(f"{'packet':<40}{'wrong order':<13}{'stateless':<11}stateful")
    for p in TRAFFIC:
        row = (acl_decision(WRONG_ORDER, p), acl_decision(STATELESS, p), stateful.decide(p))
        results[p.label.strip()] = row
        print(f"{p.label:<40}{row[0]:<13}{row[1]:<11}{row[2]}")

    # The claims of the lecture, checked:
    visitor = results["visitor connects to our web server"]
    assert visitor[0] == "deny", "first match wins: 'deny in' above the permit hides the web server"
    assert visitor[1] == visitor[2] == "permit"
    reply = results["the web server's reply"]
    assert reply[1] == reply[2] == "permit", "replies get back in"
    spoof = results["attacker, source port 443, to RDP"]
    assert spoof[1] == "permit", "the stateless reply rule lets a faked source port in"
    assert spoof[2] == "deny", "the stateful firewall finds no matching connection"
    assert results["attacker to SSH"] == ("deny", "deny", "deny"), "unsolicited inbound traffic is dropped"
    print("\nStateless rules must open whole port ranges for replies; stateful rules open exactly the replies.")


if __name__ == "__main__":
    main()
