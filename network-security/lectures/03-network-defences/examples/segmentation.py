"""Lecture 3, example 2: segmentation limits how far an attacker moves from one compromised laptop.

A small company network: user laptops, a file server, a web server in a DMZ, a database, a domain
controller, an admin jump host and a printer. Some services have a known, unpatched vulnerability. An
attacker who controls a host can exploit any vulnerable service that host can reach, take over its
host, and continue from there (lateral movement, MITRE ATT&CK TA0008).

The same hosts are tried under two policies:

* flat: every host can reach every port of every other host (a single VLAN, no internal firewall);
* segmented: zones with a default-deny policy that allows only what the business needs.

The example also counts the east-west connections a perimeter IDS never sees.

Run:  python lectures/03-network-defences/examples/segmentation.py
"""

from __future__ import annotations

from collections import deque

# host -> (zone, {port: service}); a service ending in "!" has an exploitable vulnerability
HOSTS = {
    "laptop-1": ("users", {445: "smb"}),
    "laptop-2": ("users", {445: "smb!"}),
    "printer": ("users", {9100: "jetdirect!"}),
    "file-srv": ("servers", {445: "smb!"}),
    "web-srv": ("dmz", {443: "https", 22: "ssh"}),
    "db-srv": ("data", {5432: "postgres!"}),
    "dc": ("servers", {88: "kerberos", 389: "ldap", 445: "smb!"}),
    "jump": ("admin", {22: "ssh"}),
}

# (from zone, to zone, port): the flows the business needs; everything else is denied
SEGMENTED = {
    ("users", "servers", 445),  # users open file shares
    ("users", "servers", 88),  # and log on (Kerberos, LDAP)
    ("users", "servers", 389),
    ("users", "dmz", 443),
    ("dmz", "data", 5432),  # only the web application talks to the database
    ("admin", "servers", 22),
    ("admin", "dmz", 22),
    ("admin", "data", 5432),
}


def allowed(src: str, dst: str, port: int, policy: str) -> bool:
    if policy == "flat":
        return True
    return (HOSTS[src][0], HOSTS[dst][0], port) in SEGMENTED


def attack(start: str, policy: str) -> tuple[list[str], dict[str, str]]:
    """Breadth-first lateral movement. Returns the hosts taken, in order, and how each was reached."""
    owned, via = [start], {start: "initial compromise (phishing)"}
    queue = deque([start])
    while queue:
        src = queue.popleft()
        for dst, (_, services) in HOSTS.items():
            if dst in via:
                continue
            for port, service in services.items():
                if service.endswith("!") and allowed(src, dst, port, policy):
                    owned.append(dst)
                    via[dst] = f"from {src} via {service[:-1]}/{port}"
                    queue.append(dst)
                    break
    return owned, via


def main() -> None:
    results = {}
    for policy in ("flat", "segmented"):
        owned, via = attack("laptop-1", policy)
        results[policy] = set(owned)
        print(f"{policy.capitalize()} network: the attacker controls {len(owned)} of {len(HOSTS)} hosts")
        for host in owned:
            print(f"   {host:<9} {via[host]}")
        print()

    sensor_sees = {"dmz"}  # a perimeter IDS watches the internet edge and the DMZ link
    paths = [(s, d) for s in results["flat"] for d in results["flat"] if s != d and HOSTS[d][0] not in sensor_sees]
    print(f"In the flat network, {len(paths)} attacker-reachable host pairs never cross the perimeter sensor.")
    print("Segmentation forces east-west traffic through internal firewalls, where it can be logged and inspected.")

    assert {"db-srv", "dc", "printer", "laptop-2"} <= results["flat"], "flat: one laptop leads to everything vulnerable"
    assert results["segmented"] == {"laptop-1", "file-srv", "dc"}, "segmented: only what users must reach"
    assert "db-srv" not in results["segmented"], "the database is reachable only from the DMZ and the admin zone"
    assert "laptop-2" not in results["segmented"], "users cannot reach each other's laptops"


if __name__ == "__main__":
    main()
