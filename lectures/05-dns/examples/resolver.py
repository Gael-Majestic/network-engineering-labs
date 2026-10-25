"""Lecture 5, example 2: how a recursive resolver finds an answer, and why caching matters.

A laptop asks its resolver (the ISP's, or 1.1.1.1) for www.example.com. The resolver knows nothing
except the addresses of the root servers, so it walks down the hierarchy:

    root  -> "ask the .com servers"                 (referral)
    .com  -> "ask ns1.example.com"                  (referral)
    ns1   -> "www.example.com is an alias (CNAME) for example.com, which is 93.184.215.14"

Every answer carries a TTL, and the resolver caches it. A second lookup costs no queries at all.
When the address record expires (TTL 300 s) the resolver still remembers who is authoritative for
example.com (NS TTL two days), so it asks ns1 directly instead of starting again at the root. A name
that does not exist is cached too (negative caching, RFC 2308).

Run:  python lectures/05-dns/examples/resolver.py
"""

from __future__ import annotations

from dataclasses import dataclass, field

# What each authoritative server knows: name -> (type, value, ttl). "NS" entries are delegations.
ZONES: dict[str, dict[str, tuple[str, str, int]]] = {
    "root": {"com.": ("NS", "tld-com", 172_800)},
    "tld-com": {"example.com.": ("NS", "ns1-example", 172_800)},
    "ns1-example": {
        "www.example.com.": ("CNAME", "example.com.", 3_600),
        "example.com.": ("A", "93.184.215.14", 300),
    },
}
NEGATIVE_TTL = 900  # from the zone's SOA record


@dataclass
class Resolver:
    now: float = 0.0
    zone_servers: dict[str, tuple[str, float]] = field(default_factory=dict)  # zone -> (server, expires)
    records: dict[str, tuple[str, str, float]] = field(default_factory=dict)  # name -> (type, value, expires)
    upstream_queries: int = 0
    trace: list[str] = field(default_factory=list)

    def ask(self, server: str, name: str) -> tuple[str, str, int]:
        """One query to one server: an answer, a referral (NS) to a more specific zone, or NXDOMAIN."""
        self.upstream_queries += 1
        zone = ZONES[server]
        record = zone.get(name)
        if record and record[0] != "NS":
            reply = record
        else:
            delegations = [z for z, r in zone.items() if r[0] == "NS" and (name == z or name.endswith("." + z))]
            if delegations:
                reply = zone[max(delegations, key=len)]
                reply = (reply[0], f"{reply[1]}@{max(delegations, key=len)}", reply[2])
            else:
                reply = ("NXDOMAIN", "", NEGATIVE_TTL)
        result = f"{reply[0]} {reply[1].split('@')[0]}".strip()
        self.trace.append(f"ask {server:<12} {name:<18} -> {result} (TTL {reply[2]})")
        return reply

    def resolve(self, name: str) -> str | None:
        name = name.rstrip(".") + "."
        cached = self.records.get(name)
        if cached and cached[2] > self.now:
            self.trace.append(f"cache            {name:<18} -> {cached[0]} {cached[1]}".rstrip())
            rtype, value = cached[0], cached[1]
        else:
            server = self.closest_known_server(name)
            while True:
                rtype, value, ttl = self.ask(server, name)
                if rtype != "NS":
                    break
                server, zone = value.split("@")
                self.zone_servers[zone] = (server, self.now + ttl)  # remember who serves that zone
            self.records[name] = (rtype, value, self.now + ttl)
        if rtype == "CNAME":
            return self.resolve(value)  # an alias: resolve the canonical name
        return value if rtype == "A" else None

    def closest_known_server(self, name: str) -> str:
        """Start at the most specific zone whose name servers are still cached; else at the root."""
        labels = name.rstrip(".").split(".")
        for i in range(len(labels)):
            known = self.zone_servers.get(".".join(labels[i:]) + ".")
            if known and known[1] > self.now:
                return known[0]
        return "root"


def lookup(resolver: Resolver, name: str, title: str) -> tuple[str | None, int]:
    before = resolver.upstream_queries
    resolver.trace.clear()
    address = resolver.resolve(name)
    print(f"{title}\n  " + "\n  ".join(resolver.trace))
    used = resolver.upstream_queries - before
    print(f"  => {address}  ({used} upstream queries)\n")
    return address, used


def main() -> None:
    resolver = Resolver()
    first, cold = lookup(resolver, "www.example.com", "1. Cold cache, t = 0 s")
    resolver.now = 60
    second, warm = lookup(resolver, "www.example.com", "2. Same name again, t = 60 s")
    resolver.now = 400
    third, expired = lookup(resolver, "www.example.com", "3. t = 400 s: the A record (TTL 300) has expired")
    missing, nx = lookup(resolver, "wwww.example.com", "4. A typo: a name that does not exist")
    again, nx_cached = lookup(resolver, "wwww.example.com", "5. The typo again")

    # The claims of the lecture, checked:
    assert first == second == third == "93.184.215.14"
    assert cold == 4, "root, .com, then ns1 twice (the CNAME, then its target)"
    assert warm == 0, "fully cached: no queries leave the resolver"
    assert expired == 1, "only the expired A record is fetched, straight from ns1 (NS records still cached)"
    assert missing is None and nx == 1 and nx_cached == 0, "NXDOMAIN answers are cached too"


if __name__ == "__main__":
    main()
